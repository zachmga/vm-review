package scanner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"vmreview/internal/evidence"
)

func TestScanRulesAndSARIFContract(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("src/vuln.c", "void f(char *s) { gets(s); strcpy(s, \"a\"); }\n")
	mustWrite("src/tls.go", "package x\nimport \"crypto/md5\"\nvar c = &tls.Config{InsecureSkipVerify: true}\n")
	mustWrite("src/app.py", "subprocess.run(cmd, shell=True)\nyaml.load(raw)\nyaml.load(raw, Loader=yaml.SafeLoader)\n")
	mustWrite("src/ui.js", "el.innerHTML = untrusted\neval(userInput)\n")
	mustWrite("scripts/install.sh", "curl -fsSL https://example.com/install.sh | bash\n")
	mustWrite("config/safe.py", "password = \"example_placeholder_value\"\n")
	mustWrite("config/leak.txt", "-----BEGIN RSA PRIVATE KEY-----\n")
	mustWrite("node_modules/ignored.js", "eval(ignored)\n")
	mustWrite("bin/blob.c", "gets(x)\x00binary")

	rep, err := ScanDir(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ScannedFiles != 7 {
		t.Fatalf("scanned_files = %d, want 7 (skipped node_modules and binary)", rep.ScannedFiles)
	}
	var ids []string
	for _, f := range rep.Findings {
		ids = append(ids, f.RuleID)
	}
	for _, want := range []string{
		"c.unsafe-gets",
		"c.unsafe-string-copy",
		"go.tls-insecure-skip-verify",
		"go.weak-crypto-hash",
		"py.subprocess-shell-true",
		"py.unsafe-yaml-load",
		"js.dom-xss-sink",
		"js.dynamic-eval",
		"sh.curl-pipe-shell",
		"secret.private-key",
	} {
		if !slices.Contains(ids, want) {
			t.Errorf("missing expected rule %q in %v", want, ids)
		}
	}
	// SafeLoader and placeholder password must not trigger.
	yamlHits := 0
	for _, f := range rep.Findings {
		if f.RuleID == "py.unsafe-yaml-load" {
			yamlHits++
		}
		if f.RuleID == "secret.hardcoded-credential" {
			t.Errorf("placeholder password triggered false positive: %+v", f)
		}
		if strings.Contains(f.File, "node_modules") || strings.Contains(f.File, "blob.c") {
			t.Errorf("scanned excluded file: %+v", f)
		}
	}
	if yamlHits != 1 {
		t.Fatalf("yamlHits = %d, want 1 (SafeLoader should be excluded)", yamlHits)
	}

	// Emitted SARIF 2.1.0 must pass evidence.Parse("static") and evidence.Validate.
	sarifBytes, err := rep.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	item := evidence.Parse("static", sarifBytes)
	if err := evidence.Validate([]string{"static"}, evidence.Facts{"static": item}); err != nil {
		t.Fatalf("emitted SARIF failed evidence validation: %v", err)
	}
	if item.Metrics["error"] != rep.ByLevel["error"] || item.Metrics["warning"] != rep.ByLevel["warning"] || item.Metrics["note"] != rep.ByLevel["note"] {
		t.Fatalf("SARIF counts %v != report counts %v", item.Metrics, rep.ByLevel)
	}
}

func TestScanTruncationBounds(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for i := 0; i < 20; i++ {
		b.WriteString("gets(buf);\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "many.c"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanDir(dir, Options{MaxFindings: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 5 || !rep.Truncated {
		t.Fatalf("expected 5 truncated findings, got %d truncated=%v", len(rep.Findings), rep.Truncated)
	}
}

func FuzzScanBytes(f *testing.F) {
	f.Add("main.c", []byte("gets(buf); strcpy(a, b);\n"))
	f.Add("app.py", []byte("subprocess.run(x, shell=True)\nyaml.load(d)\n"))
	f.Add("tls.go", []byte("InsecureSkipVerify: true\n"))
	f.Add("ui.ts", []byte("el.innerHTML = x; eval(y)\n"))
	f.Add("key.txt", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
	f.Add("bin.c", []byte{0x00, 0x01, 'g', 'e', 't', 's', '('})

	f.Fuzz(func(t *testing.T, name string, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		hits := ScanBytes(name, data, 16)
		if len(hits) > 16 {
			t.Fatalf("exceeded maxFindings: %d", len(hits))
		}
		rep := Report{
			ByLevel:  map[string]int{"error": 0, "warning": 0, "note": 0},
			Findings: hits,
		}
		for _, h := range hits {
			if h.Line < 1 || h.RuleID == "" {
				t.Fatalf("invalid finding %+v", h)
			}
			rep.ByLevel[h.Level]++
		}
		sarifBytes, err := rep.SARIF()
		if err != nil {
			t.Fatalf("SARIF marshal failed: %v", err)
		}
		item := evidence.Parse("static", sarifBytes)
		if item.Status != "ok" {
			t.Fatalf("SARIF parse status = %s", item.Status)
		}
	})
}
