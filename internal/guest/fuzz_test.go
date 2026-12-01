package guest

import (
	"bytes"
	"testing"

	"vmreview/internal/evidence"
)

func FuzzServe(f *testing.F) {
	f.Add([]byte(`{"checks":["packages"]}`))
	f.Add([]byte(`{"checks":["inventory","static"]}`))
	f.Add([]byte(`{"checks":["../outside"]}`))
	f.Add([]byte(`{"checks":["static"],"cmd":"pwd"}`))
	f.Add([]byte(`not json`))

	root := stage(f)
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 4096 {
			return
		}
		var out bytes.Buffer
		err := Serve(bytes.NewReader(input), &out, root)
		if err != nil {
			return
		}
		var facts evidence.Facts
		if err := evidence.Strict(out.Bytes(), &facts); err != nil {
			t.Fatalf("Serve emitted invalid JSON: %v", err)
		}
		names := make([]string, 0, len(facts))
		for k := range facts {
			names = append(names, k)
		}
		if err := evidence.Validate(names, facts); err != nil {
			t.Fatalf("Serve emitted invalid evidence: %v", err)
		}
	})
}
