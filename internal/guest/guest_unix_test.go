//go:build unix

package guest

import (
	"path/filepath"
	"syscall"
	"testing"
)

// O_NONBLOCK keeps a FIFO planted in the report folder from hanging the reader.
func TestFIFOIsInvalid(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "bom.json"), 0o644); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	if s := Observe(root, "inventory").Status; s != "invalid" {
		t.Fatalf("fifo: %s", s)
	}
}
