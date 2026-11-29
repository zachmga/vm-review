package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"vmreview/fixtures"
)

func fixture(t *testing.T, kind string) Item {
	t.Helper()
	raw, err := fixtures.Read(Files[kind])
	if err != nil {
		t.Fatal(err)
	}
	return Parse(kind, raw)
}

func TestFixtureContract(t *testing.T) {
	for _, kind := range Names {
		item := fixture(t, kind)
		if err := Validate([]string{kind}, Facts{kind: item}); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	if got := fixture(t, "inventory").Metrics["with_version"]; got != 1 {
		t.Fatalf("with_version = %d", got)
	}
	pkg := fixture(t, "packages")
	if (*pkg.Fixes)[0].Version != "1.1" || pkg.Metrics["skipped"] != 1 {
		t.Fatalf("packages = %+v", pkg)
	}
	if fixture(t, "static").Metrics["warning"] != 1 {
		t.Fatal("expected one warning")
	}
}

// decode mirrors how the controller reads guest output: strict JSON, then validation.
func decode(raw string, checks ...string) error {
	var facts Facts
	if err := Strict([]byte(raw), &facts); err != nil {
		return err
	}
	return Validate(checks, facts)
}

func TestUntrustedEvidence(t *testing.T) {
	good, _ := json.Marshal(Facts{"static": fixture(t, "static")})
	if err := decode(string(good), "static"); err != nil {
		t.Fatal(err)
	}
	digest := fixture(t, "static").Hash
	for _, bad := range []string{
		strings.Replace(string(good), `"status"`, `"message":"x","status"`, 1),
		strings.Replace(string(good), digest, "x", 1),
		strings.Replace(string(good), `"error":0`, `"error":true`, 1),
		strings.Replace(string(good), `"error":0`, `"error":-1`, 1),
		strings.Replace(string(good), `"error":0,`, ``, 1),
		strings.Replace(string(good), `"error":0`, `"error":0,"extra":1`, 1),
		`{"static":{"status":"missing","sha256":"` + digest + `"}}`,
		`{"static":{"status":"pending"}}`,
		`{"static":{"status":"missing"},"packages":{"status":"missing"}}`,
		`{"inventory":{"status":"missing"}}`,
		string(good) + ` {}`,
	} {
		if decode(bad, "static") == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	fixes := `{"packages":{"status":"ok","sha256":"` + digest + `","metrics":{"dependencies":1,"skipped":0,"advisories":1,"fix_available":1},"fix_examples":[{"package":"$(id)","advisory":"A","fixed_version":"1"}]}}`
	if decode(fixes, "packages") == nil {
		t.Error("accepted a fix example outside the label pattern")
	}
}

func TestParseEdges(t *testing.T) {
	cases := []struct {
		kind, raw string
		status    string
	}{
		{"static", `{"version":"2.1.0","runs":[{"results":[{"level":"fatal"}]}]}`, "invalid"},
		{"static", `{"version":"2.0.0","runs":[]}`, "invalid"},
		{"static", `{"version":"2.1.0","runs":[{}]}`, "ok"},
		{"inventory", `{"bomFormat":"SPDX","components":[]}`, "invalid"},
		{"inventory", `{"bomFormat":"CycloneDX"}`, "invalid"},
		{"packages", `[{"name":"a","vulns":[]}]`, "ok"},
		{"packages", `{"dependencies":[{"name":"a"}]}`, "invalid"},
		{"packages", `not json`, "invalid"},
		{"other", `{}`, "invalid"},
	}
	for _, c := range cases {
		if got := Parse(c.kind, []byte(c.raw)).Status; got != c.status {
			t.Errorf("%s %s: %s, want %s", c.kind, c.raw, got, c.status)
		}
	}
	item := Parse("static", []byte(`{"version":"2.1.0","runs":[{"results":[{},{"level":"error"},{"level":"none"}]}]}`))
	if item.Metrics["unspecified"] != 1 || item.Metrics["error"] != 1 || item.Metrics["none"] != 1 {
		t.Errorf("levels = %v", item.Metrics)
	}
	deps := `[{"name":"a","vulns":[{"id":"A1","fix_versions":["2"]},{"id":"A2","fix_versions":[]},{"id":"bad id","fix_versions":["1"]}]},` +
		`{"name":"b","vulns":[{"id":"B1","fix_versions":["3","4"]},{"id":"B2","fix_versions":["5"]},{"id":"B3","fix_versions":["6"]}]}]`
	pkg := Parse("packages", []byte(deps))
	if pkg.Metrics["advisories"] != 6 || pkg.Metrics["fix_available"] != 5 || len(*pkg.Fixes) != 3 {
		t.Fatalf("packages = %+v %v", pkg.Metrics, *pkg.Fixes)
	}
	if f := (*pkg.Fixes)[1]; f.Package != "b" || f.Advisory != "B1" || f.Version != "3" {
		t.Errorf("second example = %+v", f)
	}
}

func TestChecks(t *testing.T) {
	for _, bad := range [][]string{nil, {}, {"x"}, {"static", "static"}, {"../../outside"}, {"static", "packages", "inventory", "x"}} {
		if Checks(bad, 3) == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if Checks([]string{"static", "packages", "inventory"}, 2) == nil {
		t.Error("accepted more than the limit")
	}
}

func TestStreamingDigestAndLimits(t *testing.T) {
	raw, _ := fixtures.Read(Files["inventory"])
	padded := append(append([]byte{}, raw...), "\n\n  "...)
	sum := sha256.Sum256(padded)
	if got := Parse("inventory", padded).Hash; got != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest %s does not cover the whole file", got)
	}
	for _, bad := range []string{
		`{"bomFormat":"CycloneDX","components":[],"components":[{"version":"1"}]}`,
		`{"bomFormat":"CycloneDX","components":[]} trailing`,
		`{"bomFormat":"CycloneDX","components":[{"version":1}]}`,
		`{"dependencies":[],"dependencies":[]}`,
		`[{"name":"a","vulns":[]}`,
	} {
		kind := "inventory"
		if strings.Contains(bad, "dependencies") || strings.HasPrefix(bad, "[") {
			kind = "packages"
		}
		if s := Parse(kind, []byte(bad)).Status; s != "invalid" {
			t.Errorf("%s: %s", bad, s)
		}
	}
	big := `{"bomFormat":"CycloneDX","components":[` + strings.Repeat(" ", Limit) + `]}`
	if s := ParseReader("inventory", strings.NewReader(big)).Status; s != "oversize" {
		t.Fatalf("streamed oversize: %s", s)
	}
}

// syntheticInventory is close to the 4 MiB cap: 50,000 components. Run with -bench to see allocations.
func syntheticInventory() []byte {
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","components":[`)
	for i := 0; i < 50000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"library","name":"c%d","version":"1.0","purl":"pkg:pypi/c%d@1"}`, i, i)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

func BenchmarkParseInventory(b *testing.B) {
	raw := syntheticInventory()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		ParseReader("inventory", bytes.NewReader(raw))
	}
}
