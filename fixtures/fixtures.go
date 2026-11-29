// Package fixtures embeds the synthetic scanner exports used by the demo, tests and live model check.
package fixtures

import "embed"

//go:embed bom.json pip-audit.json static.sarif
var files embed.FS

// Read returns a fixture export by file name.
func Read(name string) ([]byte, error) { return files.ReadFile(name) }
