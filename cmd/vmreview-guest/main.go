// Command vmreview-guest is the SSH forced command installed on the review VM.
// It reads vmreview/reports relative to the guest account's home directory.
package main

import (
	"os"
	"runtime/debug"

	"vmreview/internal/guest"
)

func main() {
	// Collect parser garbage early: on a 4 MiB report this keeps peak RSS near 5 MiB for a few ms of CPU.
	debug.SetGCPercent(25)
	if os.Getenv("SSH_ORIGINAL_COMMAND") != guest.Command {
		os.Stderr.WriteString("expected the vmreview-v1 SSH command\n")
		os.Exit(2)
	}
	if err := guest.Serve(os.Stdin, os.Stdout, "vmreview/reports"); err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
}
