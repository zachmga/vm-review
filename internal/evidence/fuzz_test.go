package evidence

import (
	"bytes"
	"testing"

	"vmreview/fixtures"
)

func FuzzParseReader(f *testing.F) {
	for _, kind := range Names {
		if raw, err := fixtures.Read(Files[kind]); err == nil {
			f.Add(kind, raw)
		}
	}
	f.Add("packages", []byte(`[{"name":"a","vulns":[{"id":"CVE-1","fix_versions":["1.2"]}]}]`))
	f.Add("static", []byte(`{"version":"2.1.0","runs":[{"results":[{"level":"error"}]}]}`))
	f.Add("inventory", []byte(`{"bomFormat":"CycloneDX","components":[{"version":"1.0","purl":"pkg:generic/x@1"}]}`))

	f.Fuzz(func(t *testing.T, kind string, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		item := ParseReader(kind, bytes.NewReader(data))
		switch item.Status {
		case "ok":
			if err := Validate([]string{kind}, Facts{kind: item}); err != nil {
				t.Fatalf("ParseReader(%q) returned ok item that failed Validate: %v", kind, err)
			}
		case "invalid", "oversize":
		default:
			t.Fatalf("unexpected status %q", item.Status)
		}
	})
}

func FuzzStrictJSON(f *testing.F) {
	f.Add([]byte(`{"checks":["packages"]}`))
	f.Add([]byte(`{"checks":[]} {}`))
	f.Add([]byte(`{"checks":["static"],"extra":1}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		var dst struct {
			Checks []string `json:"checks"`
		}
		_ = Strict(data, &dst)
	})
}
