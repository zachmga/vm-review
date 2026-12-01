package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	fuzzTargetPattern = regexp.MustCompile(`^Fuzz[A-Za-z0-9_]{0,120}$`)
	pkgPattern        = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
)

type fuzzTarget struct {
	Package string `json:"package"`
	Name    string `json:"target"`
}

type fuzzResult struct {
	Package   string `json:"package"`
	Target    string `json:"target"`
	Status    string `json:"status"` // "pass" or "fail"
	ElapsedMS int64  `json:"elapsed_ms"`
}

type fuzzReport struct {
	Dir        string       `json:"dir"`
	FuzzTime   string       `json:"fuzztime"`
	TargetsRun int          `json:"targets_run"`
	Passed     int          `json:"passed"`
	Failed     int          `json:"failed"`
	Results    []fuzzResult `json:"results"`
}

// discoverFuzzTargets lists Go Fuzz* functions in dir matching pkg using `go test -list ^Fuzz`.
func discoverFuzzTargets(ctx context.Context, dir, pkg string) ([]fuzzTarget, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-list", "^Fuzz", pkg)
	cmd.Dir = dir
	cmd.Env = scrubbedEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fail("failed to list Go fuzz targets in " + dir)
	}
	var targets []fuzzTarget
	var pending []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if fuzzTargetPattern.MatchString(line) {
			pending = append(pending, line)
			continue
		}
		// Standard `go test -list` summary lines look like: "ok  \tmodule/pkg\t0.01s" or "?\tmodule/pkg\t[no test files]"
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "ok" || fields[0] == "?") {
			pkgPath := fields[1]
			for _, name := range pending {
				targets = append(targets, fuzzTarget{Package: pkgPath, Name: name})
			}
			pending = nil
		}
	}
	return targets, nil
}

// runGoFuzz executes discovered Go fuzz targets with a strict per-target duration cap.
func runGoFuzz(ctx context.Context, dir, pkg, onlyTarget string, fuzzDur time.Duration) (fuzzReport, error) {
	if !pkgPattern.MatchString(pkg) {
		return fuzzReport{}, usageError{"invalid --pkg pattern"}
	}
	if onlyTarget != "" && !fuzzTargetPattern.MatchString(onlyTarget) {
		return fuzzReport{}, usageError{"--target must match ^Fuzz[A-Za-z0-9_]{0,120}$"}
	}
	if fuzzDur < time.Second || fuzzDur > 5*time.Minute {
		return fuzzReport{}, usageError{"--fuzztime must be between 1s and 5m"}
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return fuzzReport{}, fail("fuzz --dir must be an existing Go module directory")
	}
	if _, err := exec.LookPath("go"); err != nil {
		return fuzzReport{}, fail("Could not find the Go toolchain on PATH.")
	}
	targets, err := discoverFuzzTargets(ctx, dir, pkg)
	if err != nil {
		return fuzzReport{}, err
	}
	if onlyTarget != "" {
		var filtered []fuzzTarget
		for _, t := range targets {
			if t.Name == onlyTarget {
				filtered = append(filtered, t)
			}
		}
		targets = filtered
	}
	if len(targets) == 0 {
		return fuzzReport{}, fail("no matching Fuzz* targets found")
	}
	rep := fuzzReport{
		Dir:      filepath.Clean(dir),
		FuzzTime: fuzzDur.String(),
		Results:  make([]fuzzResult, 0, len(targets)),
	}
	for _, tgt := range targets {
		start := time.Now()
		runCtx, cancel := context.WithTimeout(ctx, fuzzDur+90*time.Second)
		cmd := exec.CommandContext(runCtx, "go", "test", "-run=^$", "-fuzz=^"+tgt.Name+"$", "-fuzztime="+fuzzDur.String(), tgt.Package)
		cmd.Dir = dir
		cmd.Env = scrubbedEnv()
		err := cmd.Run()
		cancel()
		res := fuzzResult{
			Package:   tgt.Package,
			Target:    tgt.Name,
			Status:    "pass",
			ElapsedMS: time.Since(start).Milliseconds(),
		}
		if err != nil {
			res.Status = "fail"
			rep.Failed++
		} else {
			rep.Passed++
		}
		rep.TargetsRun++
		rep.Results = append(rep.Results, res)
	}
	return rep, nil
}

// sarif converts failing fuzz targets into SARIF 2.1.0 so fuzzing results feed into evidence.Parse("static", ...).
func (r fuzzReport) sarif() ([]byte, error) {
	results := make([]map[string]any, 0, r.Failed)
	for _, item := range r.Results {
		if item.Status != "fail" {
			continue
		}
		results = append(results, map[string]any{
			"ruleId": "go.fuzz-failure",
			"level":  "error",
			"message": map[string]string{
				"text": fmt.Sprintf("Go fuzz target %s in %s failed within %s.", item.Target, item.Package, r.FuzzTime),
			},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{"name": "vmreview-go-fuzzer"},
			},
			"results": results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func writeFileAtomicDir(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return errors.New("could not write output file: " + path)
	}
	return nil
}
