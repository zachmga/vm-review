//go:build !unix

package guest

import (
	"errors"
	"os"
)

// The guest is a Linux program. This fallback keeps the package testable on other controllers.
func openReport(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("symlinked report")
	}
	return os.Open(path)
}
