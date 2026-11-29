package guest

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vmreview/fixtures"
	"vmreview/internal/evidence"
)

func stage(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range evidence.Files {
		raw, err := fixtures.Read(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestServeRoundTrip(t *testing.T) {
	root := stage(t)
	var out bytes.Buffer
	if err := Serve(strings.NewReader(`{"checks":["packages","static"]}`), &out, root); err != nil {
		t.Fatal(err)
	}
	var facts evidence.Facts
	if err := evidence.Strict(out.Bytes(), &facts); err != nil {
		t.Fatal(err)
	}
	if err := evidence.Validate([]string{"packages", "static"}, facts); err != nil {
		t.Fatal(err)
	}
}

func TestRequestAllowlist(t *testing.T) {
	root := stage(t)
	for _, req := range []string{
		`{"checks":["../../outside"]}`, `{"checks":["static"],"cmd":"pwd"}`, `{"checks":[]}`,
		`{"checks":["static","static"]}`, `{"checks":"static"}`, `["static"]`, `{"checks":["static"]} {}`,
		`{"checks":["static"` + strings.Repeat(" ", 300) + `]}`,
	} {
		if Serve(strings.NewReader(req), &bytes.Buffer{}, root) == nil {
			t.Errorf("accepted %s", req)
		}
	}
}

func TestFilesystemStates(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "bom.json")
	status := func() string { return Observe(root, "inventory").Status }
	if s := status(); s != "missing" {
		t.Fatalf("missing: %s", s)
	}
	os.WriteFile(file, []byte("not json"), 0o644)
	if s := status(); s != "invalid" {
		t.Fatalf("invalid: %s", s)
	}
	limit = 3
	s := status()
	limit = evidence.Limit
	if s != "oversize" {
		t.Fatalf("oversize: %s", s)
	}
	os.Remove(file)
	if err := os.Symlink(filepath.Join(stage(t), "bom.json"), file); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if s := status(); s != "unreadable" {
		t.Fatalf("symlink: %s", s)
	}
}
