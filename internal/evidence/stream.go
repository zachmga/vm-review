package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

// Streaming keeps guest memory flat: the export is hashed as it is read, and only one array element
// is decoded at a time. Nothing larger than a single component, result or dependency is held.

var errShape = errors.New("unexpected report shape")

type walker struct{ d *json.Decoder }

func (w walker) delim(want json.Delim) error {
	tok, err := w.d.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return errShape
	}
	return nil
}

// skip consumes one value of any type without building it.
func (w walker) skip() error {
	depth := 0
	for {
		tok, err := w.d.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// object calls field for each key of the next object. A repeated key is rejected rather than counted twice.
func (w walker) object(field func(key string) error) error {
	if err := w.delim('{'); err != nil {
		return err
	}
	seen := map[string]bool{}
	for w.d.More() {
		tok, err := w.d.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if seen[key] {
			return errShape
		}
		seen[key] = true
		if err := field(key); err != nil {
			return err
		}
	}
	return w.delim('}')
}

// array calls each for every element of the next array.
func (w walker) array(each func() error) error {
	if err := w.delim('['); err != nil {
		return err
	}
	for w.d.More() {
		if err := each(); err != nil {
			return err
		}
	}
	return w.delim(']')
}

// ParseReader counts one export read from r, reading at most Limit+1 bytes.
func ParseReader(kind string, r io.Reader) Item {
	hash := sha256.New()
	counted := &countingReader{r: io.LimitReader(r, Limit+1)}
	tee := io.TeeReader(counted, hash)
	d := json.NewDecoder(tee)
	w := walker{d}
	m := make(map[string]int, len(Metrics[kind]))
	for _, key := range Metrics[kind] {
		m[key] = 0
	}
	out := Item{Status: "ok", Metrics: m}
	var err error
	switch kind {
	case "inventory":
		err = inventory(w, m)
	case "static":
		err = static(w, m)
	case "packages":
		fixes := []Fix{}
		out.Fixes = &fixes
		err = packages(w, m, &fixes)
	default:
		return Item{Status: "invalid"}
	}
	if err == nil {
		if _, tail := d.Token(); tail != io.EOF {
			err = errShape
		}
	}
	// Hash any bytes the decoder had not pulled yet, so the digest covers the whole file.
	io.Copy(hash, counted)
	if counted.n > Limit {
		return Item{Status: "oversize"}
	}
	if err != nil {
		return Item{Status: "invalid"}
	}
	out.Hash = hex.EncodeToString(hash.Sum(nil))
	return out
}

// Parse counts an export already in memory.
func Parse(kind string, raw []byte) Item {
	if len(raw) > Limit {
		return Item{Status: "oversize"}
	}
	return ParseReader(kind, bytes.NewReader(raw))
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func inventory(w walker, m map[string]int) error {
	format, components := false, false
	err := w.object(func(key string) error {
		switch key {
		case "bomFormat":
			var v string
			if err := w.d.Decode(&v); err != nil || v != "CycloneDX" {
				return errShape
			}
			format = true
		case "components":
			components = true
			return w.array(func() error {
				var c struct {
					Version *string `json:"version"`
					Purl    *string `json:"purl"`
				}
				if err := w.d.Decode(&c); err != nil {
					return err
				}
				m["components"]++
				if c.Version != nil && *c.Version != "" {
					m["with_version"]++
				}
				if c.Purl != nil && *c.Purl != "" {
					m["with_purl"]++
				}
				return nil
			})
		default:
			return w.skip()
		}
		return nil
	})
	if err == nil && (!format || !components) {
		err = errShape
	}
	return err
}

func static(w walker, m map[string]int) error {
	version, runs := false, false
	err := w.object(func(key string) error {
		switch key {
		case "version":
			var v string
			if err := w.d.Decode(&v); err != nil || v != "2.1.0" {
				return errShape
			}
			version = true
		case "runs":
			runs = true
			return w.array(func() error {
				return w.object(func(key string) error {
					if key != "results" {
						return w.skip()
					}
					return w.array(func() error {
						var r struct {
							Level *string `json:"level"`
						}
						if err := w.d.Decode(&r); err != nil {
							return err
						}
						level := "unspecified"
						if r.Level != nil {
							level = *r.Level
						}
						if _, ok := m[level]; !ok {
							return errShape
						}
						m[level]++
						return nil
					})
				})
			})
		default:
			return w.skip()
		}
		return nil
	})
	if err == nil && (!version || !runs) {
		err = errShape
	}
	return err
}

func packages(w walker, m map[string]int, fixes *[]Fix) error {
	each := func() error {
		var d dependency
		if err := w.d.Decode(&d); err != nil {
			return err
		}
		m["dependencies"]++
		if d.Skip != nil {
			m["skipped"]++
			return nil
		}
		if d.Vulns == nil {
			return errShape
		}
		for _, a := range *d.Vulns {
			m["advisories"]++
			if len(a.Versions) == 0 {
				continue
			}
			m["fix_available"]++
			if f := (Fix{d.Name, a.ID, a.Versions[0]}); len(*fixes) < 3 && validFix(f) {
				*fixes = append(*fixes, f)
			}
		}
		return nil
	}
	// pip-audit writes {"dependencies":[...]}; older versions wrote a bare array.
	tok, err := w.d.Token()
	if err != nil {
		return err
	}
	if tok == json.Delim('[') {
		for w.d.More() {
			if err := each(); err != nil {
				return err
			}
		}
		return w.delim(']')
	}
	if tok != json.Delim('{') {
		return errShape
	}
	found := false
	seen := map[string]bool{}
	for w.d.More() {
		tok, err := w.d.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if seen[key] {
			return errShape
		}
		seen[key] = true
		if key != "dependencies" {
			if err := w.skip(); err != nil {
				return err
			}
			continue
		}
		found = true
		if err := w.array(each); err != nil {
			return err
		}
	}
	if err := w.delim('}'); err != nil {
		return err
	}
	if !found {
		return errShape
	}
	return nil
}
