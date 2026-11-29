//go:build unix

package guest

import (
	"os"
	"syscall"
)

func openReport(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
