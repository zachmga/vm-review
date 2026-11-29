// Package evidence turns staged scanner exports into bounded counters and validates them on the controller.
package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
)

// Limit caps each staged export read on the guest.
const Limit = 4 << 20

// Names lists the checks in a stable order.
var Names = []string{"inventory", "packages", "static"}

// Files maps each check to its staged export.
var Files = map[string]string{"inventory": "bom.json", "packages": "pip-audit.json", "static": "static.sarif"}

// Metrics lists the counters each check reports.
var Metrics = map[string][]string{
	"inventory": {"components", "with_version", "with_purl"},
	"packages":  {"dependencies", "skipped", "advisories", "fix_available"},
	"static":    {"error", "warning", "note", "none", "unspecified"},
}

var failures = []string{"missing", "invalid", "unreadable", "oversize"}
var label = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+!-]{0,63}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Fix is one package/advisory/fixed-version example, in report order.
type Fix struct {
	Package  string `json:"package"`
	Advisory string `json:"advisory"`
	Version  string `json:"fixed_version"`
}

// Item is the observation for one export. Failed reads carry only Status.
type Item struct {
	Status  string         `json:"status"`
	Hash    string         `json:"sha256,omitempty"`
	Metrics map[string]int `json:"metrics,omitempty"`
	Fixes   *[]Fix         `json:"fix_examples,omitempty"`
}

// Facts maps check names to observations.
type Facts map[string]Item

// Strict decodes exactly one JSON value into dest and rejects unknown struct fields.
func Strict(raw []byte, dest any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

// Checks validates a list of 1 to max distinct known check names.
func Checks(names []string, max int) error {
	if len(names) < 1 || len(names) > max {
		return errors.New("invalid number of checks")
	}
	for i, n := range names {
		if _, ok := Files[n]; !ok || slices.Contains(names[:i], n) {
			return errors.New("unknown or repeated check")
		}
	}
	return nil
}

func validFix(f Fix) bool {
	return label.MatchString(f.Package) && label.MatchString(f.Advisory) && label.MatchString(f.Version)
}

// Validate treats guest output as untrusted and checks it exactly matches the requested checks.
func Validate(names []string, facts Facts) error {
	if len(facts) != len(names) {
		return errors.New("guest response did not match the requested checks")
	}
	for _, n := range names {
		v, ok := facts[n]
		if !ok {
			return errors.New("guest response did not match the requested checks")
		}
		if v.Status != "ok" {
			if !slices.Contains(failures, v.Status) || v.Hash != "" || v.Metrics != nil || v.Fixes != nil {
				return errors.New("invalid report status")
			}
			continue
		}
		if !digest.MatchString(v.Hash) || len(v.Metrics) != len(Metrics[n]) {
			return errors.New("invalid evidence digest or counters")
		}
		for _, key := range Metrics[n] {
			count, ok := v.Metrics[key]
			if !ok || count < 0 || int64(count) > 1<<31 {
				return errors.New("invalid evidence digest or counters")
			}
		}
		if n == "packages" {
			if v.Fixes == nil || len(*v.Fixes) > 3 {
				return errors.New("unexpected number of fix examples")
			}
			for _, f := range *v.Fixes {
				if !validFix(f) {
					return errors.New("invalid fix example")
				}
			}
		} else if v.Fixes != nil {
			return errors.New("unexpected fields in guest evidence")
		}
	}
	return nil
}

// dependency is one pip-audit entry, decoded one at a time by the streaming parser.
type dependency struct {
	Name  string           `json:"name"`
	Skip  *json.RawMessage `json:"skip_reason"`
	Vulns *[]struct {
		ID       string   `json:"id"`
		Versions []string `json:"fix_versions"`
	} `json:"vulns"`
}
