//go:build android

package main

import (
	"os"

	"github.com/apex/log"
	"golang.org/x/sys/unix"
)

// discardHandler swallows every apex/log entry. The embedded OpenVPN kernel
// logs through that global logger, whose default handler writes to standard
// error, which Android forwards to logcat.
type discardHandler struct{}

func (discardHandler) HandleLog(*log.Entry) error { return nil }

// init enforces the no-logging rule at the process level, before the first JNI
// call is served. The apex/log handler above already covers the vendored
// loggers; redirecting standard output and standard error to /dev/null also
// covers a dependency that writes directly, including a runtime panic report.
func init() {
	log.SetHandler(discardHandler{})
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer null.Close()
	_ = unix.Dup2(int(null.Fd()), int(os.Stdout.Fd()))
	_ = unix.Dup2(int(null.Fd()), int(os.Stderr.Fd()))
}
