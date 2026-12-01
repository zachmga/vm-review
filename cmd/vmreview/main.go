// Command vmreview directs a small model through a defensive review of a VM's staged scanner reports.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"vmreview/internal/scanner"
)

const serverVersion = "2.0.0"

// Seams for tests: model construction and the SSH transport.
var (
	newWorker    = live
	newCollector = sshCollector
)

const usageText = `usage: vmreview <command> [flags]

commands:
  run          Run a worker round or an API-guided sequence
  show         Read a saved checkpoint
  memory       Store or recall bounded defensive notes in SQLite (put | list)
  export-sft   Export validated Unsloth-ready conversational JSONL from SQLite/fixtures
  scan         Run linear-time regex bug scanner over a source tree (optional SARIF 2.1.0)
  fuzz         Run Go Fuzz* targets in a repository with a bounded time budget
  check-ssh    Verify the guest and report availability without using a model
  check-model  Test live worker selection and interpretation on synthetic evidence
  serve        Serve the SQLite-backed supervisor and memory tools over MCP stdio
  demo         Exercise the review loop with offline fixture models and data
  version      Print the version

Run "vmreview <command> -h" for flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// usageError exits with status 2, like a flag parse failure.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// parse accepts flags before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		if args[0] == "--" {
			return append(positional, args[1:]...), nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usageText)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	var last string
	err := dispatch(ctx, args[0], args[1:], stdin, stdout, stderr, &last)
	if err == nil {
		return 0
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var ue usageError
	if errors.As(err, &ue) || strings.HasPrefix(err.Error(), "flag ") {
		fmt.Fprintln(stderr, "vmreview:", err)
		return 2
	}
	report := map[string]string{"error": err.Error()}
	if last != "" {
		report["last_saved_checkpoint"] = last
	}
	raw, _ := json.Marshal(report)
	fmt.Fprintln(stderr, string(raw))
	return 1
}

func printJSON(w io.Writer, v any, indent bool) error {
	var raw []byte
	var err error
	if indent {
		raw, err = json.MarshalIndent(v, "", "  ")
	} else {
		raw, err = json.Marshal(v)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(raw))
	return err
}

func splitChecks(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	checks := strings.Split(s, ",")
	for i := range checks {
		checks[i] = strings.TrimSpace(checks[i])
	}
	if err := validChecks(checks); err != nil {
		return nil, usageError{err.Error()}
	}
	return checks, nil
}

func dispatch(ctx context.Context, command string, args []string, stdin io.Reader, stdout, stderr io.Writer, last *string) error {
	fs := flag.NewFlagSet("vmreview "+command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "", "Trusted OpenSSH host alias")
	db := fs.String("db", defaultDB, "Checkpoint database")
	sshConfig := fs.String("ssh-config", "", "Optional operator-owned SSH config file")
	worker := fs.String("worker", defaultWorker, "Worker PROVIDER:MODEL")
	fixtures := false
	if command == "run" || command == "show" || command == "memory" || command == "export-sft" {
		fs.BoolVar(&fixtures, "fixtures", false, "Use the embedded synthetic exports and their checkpoint scope")
	}
	selectSource := func() error {
		if !fixtures {
			return validHost(*host)
		}
		if *host != "" || *sshConfig != "" {
			return usageError{"--fixtures cannot be combined with an SSH target"}
		}
		*host = "fixtures:synthetic"
		explicitDB := false
		fs.Visit(func(f *flag.Flag) { if f.Name == "db" { explicitDB = true } })
		if !explicitDB {
			*db = ".vmreview/fixtures.sqlite3"
		}
		return nil
	}
	switch command {
	case "version":
		fmt.Fprintln(stdout, serverVersion)
		return nil

	case "demo":
		if _, err := parse(fs, args); err != nil {
			return err
		}
		out, err := demo(ctx)
		if err != nil {
			return err
		}
		return printJSON(stdout, out, true)

	case "check-model":
		if _, err := parse(fs, args); err != nil {
			return err
		}
		m, err := newWorker(*worker)
		if err != nil {
			return err
		}
		out, err := checkModel(ctx, *worker, m)
		if err != nil {
			return err
		}
		return printJSON(stdout, out, true)

	case "check-ssh":
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if err := validHost(*host); err != nil {
			return err
		}
		facts, err := newCollector(*host, *sshConfig)(ctx, []string{"static", "packages", "inventory"})
		if err != nil {
			return err
		}
		status := map[string]string{}
		for k, v := range facts {
			status[k] = v.Status
		}
		return printJSON(stdout, status, false)

	case "serve":
		demoMode := fs.Bool("demo", false, "Use synthetic reports and a scripted worker")
		fs.Lookup("db").DefValue = ""
		*db = ""
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *demoMode == (*host != "") {
			return usageError{"serve needs exactly one of --host or --demo"}
		}
		var r *relay
		if *demoMode {
			path := *db
			if path == "" {
				path = ".vmreview/demo.sqlite3"
			}
			s, err := openStore(path, "demo:fixture")
			if err != nil {
				return err
			}
			defer s.close()
			r = newRelay(s, newFixture, fixtureFacts)
		} else {
			if err := validHost(*host); err != nil {
				return err
			}
			path := *db
			if path == "" {
				path = defaultDB
			}
			s, err := openStore(path, *host)
			if err != nil {
				return err
			}
			defer s.close()
			spec := *worker
			r = newRelay(s, func() (model, error) { return newWorker(spec) }, newCollector(*host, *sshConfig))
		}
		return serveMCP(ctx, r, stdin, stdout)

	case "show":
		ids, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(ids) != 1 {
			return usageError{"show needs one checkpoint ID"}
		}
		if err := selectSource(); err != nil {
			return err
		}
		if info, err := os.Stat(*db); err != nil || !info.Mode().IsRegular() {
			return fail("Checkpoint database does not exist.")
		}
		s, err := openStore(*db, *host)
		if err != nil {
			return err
		}
		defer s.close()
		p, err := s.load(ids[0])
		if err != nil {
			return err
		}
		return printJSON(stdout, p, true)

	case "memory":
		topic := fs.String("topic", "", "Short topic key (at most 64 characters)")
		summary := fs.String("summary", "", "Compact defensive summary to store (at most 400 characters)")
		checkpoint := fs.String("checkpoint", "", "Optional checkpoint ID grounding this memory entry")
		query := fs.String("query", "", "Optional case-insensitive substring filter for list")
		limit := fs.Int("limit", 10, "Maximum entries to return for list (1-50)")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 || (pos[0] != "put" && pos[0] != "list") {
			return usageError{"memory needs subcommand put or list"}
		}
		if err := selectSource(); err != nil {
			return err
		}
		if pos[0] == "list" {
			if info, err := os.Stat(*db); err != nil || !info.Mode().IsRegular() {
				return printJSON(stdout, map[string]any{"entries": []MemoryEntry{}}, false)
			}
		}
		s, err := openStore(*db, *host)
		if err != nil {
			return err
		}
		defer s.close()
		if pos[0] == "put" {
			entry, err := s.putMemory(*topic, *summary, *checkpoint)
			if err != nil {
				return err
			}
			return printJSON(stdout, entry, false)
		}
		entries, err := s.listMemory(*topic, *query, *limit)
		if err != nil {
			return err
		}
		return printJSON(stdout, map[string]any{"entries": entries}, false)

	case "export-sft":
		inPath := fs.String("in", "", "Optional custom conversational JSONL file to validate and merge")
		outPath := fs.String("out", "", "Write JSONL output to this path (default stdout)")
		seed := fs.Bool("seed-fixtures", false, "Include deterministic schema-verified fixture examples")
		allHosts := fs.Bool("all-hosts", false, "Export checkpoints across every host in the database")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var packets []Packet
		if *host != "" || fixtures || *allHosts {
			if !*allHosts {
				if err := selectSource(); err != nil {
					return err
				}
			}
			if info, err := os.Stat(*db); err == nil && info.Mode().IsRegular() {
				s, err := openStore(*db, *host)
				if err != nil {
					return err
				}
				packets, err = s.listPackets(*allHosts)
				s.close()
				if err != nil {
					return err
				}
			}
		}
		if len(packets) == 0 && !*seed && *inPath == "" {
			return usageError{"export-sft needs a database with checkpoints, --seed-fixtures, or --in PATH"}
		}
		var out io.Writer = stdout
		var f *os.File
		if *outPath != "" {
			var err error
			f, err = os.Create(*outPath)
			if err != nil {
				return err
			}
			defer f.Close()
			out = f
		}
		n, err := exportSFT(ctx, packets, *inPath, *seed, out)
		if err != nil {
			return err
		}
		if f != nil {
			if err := f.Close(); err != nil {
				return err
			}
			return printJSON(stdout, map[string]any{"written": n, "out": *outPath}, false)
		}
		return nil

	case "scan":
		dir := fs.String("dir", ".", "Source directory to scan")
		sarifOut := fs.String("sarif", "", "Optional output path for SARIF 2.1.0 report")
		maxFiles := fs.Int("max-files", scanner.DefaultMaxFiles, "Maximum source files to scan")
		maxFindings := fs.Int("max-findings", scanner.DefaultMaxFindings, "Maximum findings to record")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		rep, err := scanner.ScanDir(*dir, scanner.Options{MaxFiles: *maxFiles, MaxFindings: *maxFindings})
		if err != nil {
			return err
		}
		if *sarifOut != "" {
			raw, err := rep.SARIF()
			if err != nil {
				return err
			}
			if err := writeFileAtomicDir(*sarifOut, raw); err != nil {
				return err
			}
			return printJSON(stdout, map[string]any{
				"scanned_files":  rep.ScannedFiles,
				"skipped_files":  rep.SkippedFiles,
				"truncated":      rep.Truncated,
				"by_level":       rep.ByLevel,
				"total_findings": len(rep.Findings),
				"sarif_out":      *sarifOut,
			}, false)
		}
		return printJSON(stdout, rep, true)

	case "fuzz":
		dir := fs.String("dir", ".", "Go module directory containing Fuzz* targets")
		pkg := fs.String("pkg", "./...", "Go package pattern to fuzz")
		target := fs.String("target", "", "Optional specific Fuzz* function name")
		fuzzTime := fs.String("fuzztime", "5s", "Fuzz budget per target (1s to 5m)")
		sarifOut := fs.String("sarif", "", "Optional output path for SARIF 2.1.0 summary")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		dur, err := time.ParseDuration(*fuzzTime)
		if err != nil {
			return usageError{"invalid --fuzztime duration"}
		}
		rep, err := runGoFuzz(ctx, *dir, *pkg, *target, dur)
		if err != nil {
			return err
		}
		if *sarifOut != "" {
			raw, err := rep.sarif()
			if err != nil {
				return err
			}
			if err := writeFileAtomicDir(*sarifOut, raw); err != nil {
				return err
			}
		}
		if err := printJSON(stdout, rep, true); err != nil {
			return err
		}
		if rep.Failed > 0 {
			return fail("one or more Go fuzz targets failed")
		}
		return nil

	case "run":
		objective := fs.String("objective", "", "Start a fresh review with this question")
		after := fs.String("after", "", "Continue from a checkpoint ID for this host")
		focus := fs.String("focus", "", "Narrow this round to a specific question")
		advisorSpec := fs.String("advisor", "", "Optional API supervisor PROVIDER:MODEL")
		rounds := fs.Int("rounds", 1, "Rounds (1-3); more than one requires --advisor")
		checksFlag := fs.String("checks", "", "Comma-separated checks to collect in the first round, skipping the selection call")
		skipNote := fs.Bool("skip-note", false, "Return measured facts only, with no interpretation call")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if set["objective"] == set["after"] {
			return usageError{"run needs exactly one of --objective or --after"}
		}
		if *rounds < 1 || *rounds > 3 {
			return usageError{"--rounds must be 1, 2 or 3"}
		}
		if err := selectSource(); err != nil {
			return err
		}
		if *rounds > 1 && *advisorSpec == "" {
			return fail("Multiple rounds require --advisor. Codex can guide individual runs with --after.")
		}
		if *skipNote && *rounds > 1 {
			return usageError{"--skip-note applies to single rounds"}
		}
		checks, err := splitChecks(*checksFlag)
		if err != nil {
			return err
		}
		s, err := openStore(*db, *host)
		if err != nil {
			return err
		}
		defer s.close()
		var previous *Packet
		var goal string
		if set["after"] {
			p, err := s.load(*after)
			if err != nil {
				return err
			}
			previous, goal = &p, p.Objective
		} else if goal, err = short(*objective, 240, false); err != nil {
			return err
		}
		question := goal
		if set["focus"] {
			if question, err = short(*focus, 240, false); err != nil {
				return err
			}
		}
		var advisor model
		if *advisorSpec != "" {
			if advisor, err = newWorker(*advisorSpec); err != nil {
				return err
			}
		}
		spec := *worker
		save := func(p *Packet, parent *Packet) error {
			if err := s.save(p, parent); err != nil {
				return err
			}
			*last = p.ID
			return nil
		}
		var fetch collector = fixtureFacts
		if !fixtures {
			fetch = newCollector(*host, *sshConfig)
		}
		p, reason, err := runRounds(ctx, func() (model, error) { return newWorker(spec) }, advisor,
			fetch, goal, question, previous, *rounds,
			options{Checks: checks, SkipNote: *skipNote}, save)
		if err != nil {
			return err
		}
		out := map[string]any{"checkpoint": p, "stop_reason": reason}
		if fixtures {
			out["evidence_source"] = "synthetic fixtures"
		}
		if advisor != nil {
			out["advisor_usage_total"] = advisor.usage()
		}
		return printJSON(stdout, out, false)
	}
	return usageError{"unknown command " + command}
}
