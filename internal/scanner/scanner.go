// Package scanner runs linear-time Go RE2 regex rules over source trees to flag common,
// easy-to-identify security bugs and emits SARIF 2.1.0 compatible with internal/evidence.
package scanner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	DefaultMaxFiles     = 5000
	DefaultMaxFindings  = 500
	DefaultMaxFileBytes = 1 << 20 // 1 MiB per source file
)

// Rule is one defensive regex check. Go's regexp uses RE2 (linear time), preventing ReDoS on untrusted code.
type Rule struct {
	ID         string
	Level      string // "error", "warning", or "note"
	Extensions []string
	Message    string
	Pattern    *regexp.Regexp
	Exclude    *regexp.Regexp
}

// Finding is one matched rule occurrence. Snippets are omitted so leaked secrets never enter reports.
type Finding struct {
	RuleID  string `json:"rule_id"`
	Level   string `json:"level"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// Options bounds directory walking and memory usage.
type Options struct {
	MaxFiles     int
	MaxFindings  int
	MaxFileBytes int64
}

// Report summarizes one directory scan.
type Report struct {
	ScannedFiles int            `json:"scanned_files"`
	SkippedFiles int            `json:"skipped_files"`
	Truncated    bool           `json:"truncated,omitempty"`
	ByLevel      map[string]int `json:"by_level"`
	Findings     []Finding      `json:"findings"`
}

var skipDirs = map[string]bool{
	".git":         true,
	".venv":        true,
	"venv":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"target":       true,
	"__pycache__":  true,
	".vmreview":    true,
}

var (
	cExts  = []string{".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm"}
	goExts = []string{".go"}
	pyExts = []string{".py"}
	jsExts = []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
	shExts = []string{".sh", ".bash", ".zsh"}
)

var placeholderSecret = regexp.MustCompile(`(?i)(example|sample|dummy|test|fixture|placeholder|changeme|your[_-]|xxxx|redacted|fake|mock)`)

// DefaultRules is the curated catalog of high-signal, low-noise defensive bug patterns.
var DefaultRules = []Rule{
	// C / C++ / Objective-C memory safety & command execution
	{
		ID:         "c.unsafe-gets",
		Level:      "error",
		Extensions: cExts,
		Message:    "Unbounded gets() causes stack buffer overflows; replace with fgets().",
		Pattern:    regexp.MustCompile(`\bgets\s*\(`),
	},
	{
		ID:         "c.unsafe-string-copy",
		Level:      "warning",
		Extensions: cExts,
		Message:    "Unbounded strcpy/strcat/sprintf/vsprintf can overflow buffers; use bounded snprintf/strlcpy.",
		Pattern:    regexp.MustCompile(`\b(strcpy|strcat|sprintf|vsprintf)\s*\(`),
	},
	{
		ID:         "c.unsafe-temp-file",
		Level:      "warning",
		Extensions: cExts,
		Message:    "mktemp/tmpnam creates TOCTOU temp-file races; use mkstemp().",
		Pattern:    regexp.MustCompile(`\b(mktemp|tmpnam)\s*\(`),
	},
	{
		ID:         "c.shell-exec",
		Level:      "warning",
		Extensions: cExts,
		Message:    "system()/popen() invokes a shell; verify arguments cannot be attacker-controlled or use execve().",
		Pattern:    regexp.MustCompile(`\b(system|popen)\s*\(`),
	},
	// Go security anti-patterns
	{
		ID:         "go.tls-insecure-skip-verify",
		Level:      "error",
		Extensions: goExts,
		Message:    "TLS InsecureSkipVerify disables certificate validation and enables MITM attacks.",
		Pattern:    regexp.MustCompile(`InsecureSkipVerify\s*:\s*true`),
	},
	{
		ID:         "go.weak-crypto-hash",
		Level:      "note",
		Extensions: goExts,
		Message:    "Weak hash package (crypto/md5 or crypto/sha1); avoid for signatures, passwords, or integrity checks.",
		Pattern:    regexp.MustCompile(`"crypto/(md5|sha1)"`),
	},
	{
		ID:         "go.exec-shell",
		Level:      "warning",
		Extensions: goExts,
		Message:    "exec.Command invokes a shell interpreter; pass explicit argv directly without sh/bash -c.",
		Pattern:    regexp.MustCompile(`exec\.Command(Context)?\s*\([^)]*"(sh|bash|/bin/sh|/bin/bash|cmd|powershell)"`),
	},
	{
		ID:         "go.sql-format-query",
		Level:      "warning",
		Extensions: goExts,
		Message:    "Formatted SQL string detected; use parameterized query placeholders instead of fmt.Sprintf.",
		Pattern:    regexp.MustCompile(`(?i)fmt\.Sprintf\s*\(\s*["'\x60]\s*(SELECT|INSERT|UPDATE|DELETE)\b`),
	},
	// Python security anti-patterns
	{
		ID:         "py.subprocess-shell-true",
		Level:      "error",
		Extensions: pyExts,
		Message:    "subprocess called with shell=True risks command injection; pass an argv list with shell=False.",
		Pattern:    regexp.MustCompile(`\bsubprocess\.(run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True`),
	},
	{
		ID:         "py.os-system",
		Level:      "warning",
		Extensions: pyExts,
		Message:    "os.system/os.popen executes via shell; replace with subprocess.run([...], shell=False).",
		Pattern:    regexp.MustCompile(`\bos\.(system|popen)\s*\(`),
	},
	{
		ID:         "py.unsafe-deserialization",
		Level:      "error",
		Extensions: pyExts,
		Message:    "pickle/marshal deserialization of untrusted data enables arbitrary code execution.",
		Pattern:    regexp.MustCompile(`\b(pickle|cPickle|marshal)\.loads?\s*\(`),
	},
	{
		ID:         "py.unsafe-yaml-load",
		Level:      "error",
		Extensions: pyExts,
		Message:    "yaml.load without SafeLoader can execute arbitrary Python objects; use yaml.safe_load().",
		Pattern:    regexp.MustCompile(`\byaml\.load\s*\(`),
		Exclude:    regexp.MustCompile(`(SafeLoader|CSafeLoader)`),
	},
	{
		ID:         "py.dynamic-eval-exec",
		Level:      "warning",
		Extensions: pyExts,
		Message:    "eval()/exec() evaluates dynamic code; verify input is never untrusted.",
		Pattern:    regexp.MustCompile(`(^|[^\w.])(eval|exec)\s*\(`),
	},
	// JavaScript / TypeScript security anti-patterns
	{
		ID:         "js.dom-xss-sink",
		Level:      "warning",
		Extensions: jsExts,
		Message:    "Direct HTML injection sink (innerHTML/dangerouslySetInnerHTML/document.write); sanitize or use textContent.",
		Pattern:    regexp.MustCompile(`(\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()`),
	},
	{
		ID:         "js.dynamic-eval",
		Level:      "error",
		Extensions: jsExts,
		Message:    "eval() or new Function() executes arbitrary code; avoid with untrusted input.",
		Pattern:    regexp.MustCompile(`((^|[^\w.])eval\s*\(|new\s+Function\s*\()`),
	},
	{
		ID:         "js.child-process-exec",
		Level:      "warning",
		Extensions: jsExts,
		Message:    "child_process.exec/execSync runs a shell; prefer execFile/spawn with explicit argv.",
		Pattern:    regexp.MustCompile(`\b(child_process\.)?(exec|execSync)\s*\(`),
		Exclude:    regexp.MustCompile(`\bRegExp\b|\.exec\(`),
	},
	// Shell anti-patterns
	{
		ID:         "sh.curl-pipe-shell",
		Level:      "warning",
		Extensions: shExts,
		Message:    "Piping remote curl/wget output directly into sh/bash skips integrity verification.",
		Pattern:    regexp.MustCompile(`\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b`),
	},
	// Cross-language secrets & private keys
	{
		ID:      "secret.private-key",
		Level:   "error",
		Message: "Private key material detected in source tree; remove and rotate credential.",
		Pattern: regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
	},
	{
		ID:      "secret.cloud-or-api-token",
		Level:   "error",
		Message: "Possible hardcoded cloud or API token detected; move to environment or secret manager.",
		Pattern: regexp.MustCompile(`\b(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|AIza[0-9A-Za-z_-]{35}|sk-ant-[A-Za-z0-9_-]{20,})\b`),
		Exclude: placeholderSecret,
	},
	{
		ID:      "secret.hardcoded-credential",
		Level:   "warning",
		Message: "Possible hardcoded secret or password literal; confirm it is not a real credential.",
		Pattern: regexp.MustCompile(`(?i)\b(password|passwd|api_secret|client_secret|private_token)\s*[:=]\s*["'][^"'\s]{10,}["']`),
		Exclude: placeholderSecret,
	},
}

func isBinary(sample []byte) bool {
	if len(sample) > 512 {
		sample = sample[:512]
	}
	return bytes.IndexByte(sample, 0) >= 0
}

func ruleMatchesExt(r Rule, ext string) bool {
	if len(r.Extensions) == 0 {
		return true
	}
	return slices.Contains(r.Extensions, ext)
}

// ScanBytes runs DefaultRules against one in-memory file buffer, capped at maxFindings.
func ScanBytes(relPath string, data []byte, maxFindings int) []Finding {
	if maxFindings <= 0 || len(data) == 0 || isBinary(data) {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	var active []Rule
	for _, r := range DefaultRules {
		if ruleMatchesExt(r, ext) {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return nil
	}
	rel := filepath.ToSlash(relPath)
	var findings []Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 16<<10), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if len(line) > 8192 {
			continue // skip minified blobs
		}
		for _, r := range active {
			if !r.Pattern.MatchString(line) {
				continue
			}
			if r.Exclude != nil && r.Exclude.MatchString(line) {
				continue
			}
			findings = append(findings, Finding{
				RuleID:  r.ID,
				Level:   r.Level,
				File:    rel,
				Line:    lineNo,
				Message: r.Message,
			})
			if len(findings) >= maxFindings {
				return findings
			}
		}
	}
	return findings
}

// ScanDir walks root safely (skipping symlinks, binaries, and build/vendor folders) and returns a bounded Report.
func ScanDir(root string, opt Options) (Report, error) {
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = DefaultMaxFiles
	}
	if opt.MaxFindings <= 0 {
		opt.MaxFindings = DefaultMaxFindings
	}
	if opt.MaxFileBytes <= 0 {
		opt.MaxFileBytes = DefaultMaxFileBytes
	}
	info, err := os.Stat(root)
	if err != nil {
		return Report{}, err
	}
	if !info.IsDir() {
		return Report{}, errors.New("scan target must be a directory")
	}
	rep := Report{
		ByLevel:  map[string]int{"error": 0, "warning": 0, "note": 0},
		Findings: []Finding{},
	}
	errStop := errors.New("stop")
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			rep.SkippedFiles++
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			rep.SkippedFiles++
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			rep.SkippedFiles++
			return nil
		}
		if rep.ScannedFiles >= opt.MaxFiles {
			rep.Truncated = true
			return errStop
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > opt.MaxFileBytes {
			rep.SkippedFiles++
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			rep.SkippedFiles++
			return nil
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, opt.MaxFileBytes+1))
		f.Close()
		if readErr != nil || int64(len(raw)) > opt.MaxFileBytes || isBinary(raw) {
			rep.SkippedFiles++
			return nil
		}
		rep.ScannedFiles++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = d.Name()
		}
		rem := opt.MaxFindings - len(rep.Findings)
		for _, hit := range ScanBytes(rel, raw, rem) {
			rep.Findings = append(rep.Findings, hit)
			rep.ByLevel[hit.Level]++
		}
		if len(rep.Findings) >= opt.MaxFindings {
			rep.Truncated = true
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return Report{}, err
	}
	return rep, nil
}

// SARIF marshals the scan Report as SARIF 2.1.0, directly compatible with evidence.Parse("static", ...).
func (r Report) SARIF() ([]byte, error) {
	type region struct {
		StartLine int `json:"startLine"`
	}
	type artifactLocation struct {
		URI string `json:"uri"`
	}
	type physicalLocation struct {
		ArtifactLocation artifactLocation `json:"artifactLocation"`
		Region           region           `json:"region"`
	}
	type location struct {
		PhysicalLocation physicalLocation `json:"physicalLocation"`
	}
	type message struct {
		Text string `json:"text"`
	}
	type result struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   message    `json:"message"`
		Locations []location `json:"locations"`
	}
	results := make([]result, 0, len(r.Findings))
	for _, f := range r.Findings {
		results = append(results, result{
			RuleID:  f.RuleID,
			Level:   f.Level,
			Message: message{Text: f.Message},
			Locations: []location{{
				PhysicalLocation: physicalLocation{
					ArtifactLocation: artifactLocation{URI: f.File},
					Region:           region{StartLine: f.Line},
				},
			}},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name": "vmreview-regex-scanner",
				},
			},
			"results": results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}
