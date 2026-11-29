// Package guest answers one read-only request against administrator-staged exports.
package guest

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"vmreview/internal/evidence"
)

// Command is the only SSH command the forced-command reader accepts.
const Command = "vmreview-v1"

// limit is a variable so tests can exercise the oversize path.
var limit int64 = evidence.Limit

// Observe reads one export without following a final symlink or blocking on a FIFO.
func Observe(root, kind string) evidence.Item {
	file, err := openReport(filepath.Join(root, evidence.Files[kind]))
	if errors.Is(err, os.ErrNotExist) {
		return evidence.Item{Status: "missing"}
	}
	if err != nil {
		return evidence.Item{Status: "unreadable"}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return evidence.Item{Status: "invalid"}
	}
	if info.Size() > limit {
		return evidence.Item{Status: "oversize"}
	}
	return evidence.ParseReader(kind, file)
}

// Serve reads at most 256 bytes of {"checks":[...]} and writes one JSON object of observations.
func Serve(in io.Reader, out io.Writer, root string) error {
	raw, err := io.ReadAll(io.LimitReader(in, 257))
	if err != nil || len(raw) > 256 {
		return errors.New("invalid check request")
	}
	var req struct {
		Checks []string `json:"checks"`
	}
	if evidence.Strict(raw, &req) != nil || evidence.Checks(req.Checks, len(evidence.Files)) != nil {
		return errors.New("invalid check request")
	}
	facts := make(evidence.Facts, len(req.Checks))
	for _, kind := range req.Checks {
		facts[kind] = Observe(root, kind)
	}
	return json.NewEncoder(out).Encode(facts)
}
