//go:build linux || darwin

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The test binary re-runs itself as taintwatch: SIGPIPE only applies to the real
// stdout of a process, so an in-process writer cannot show this failure.
func TestClosedStdoutPipe(t *testing.T) {
	if os.Getenv("TAINTWATCH_PIPE_CHILD") == "1" {
		os.Args = []string{"taintwatch", "hook", "pre", "--fail-mode", os.Getenv("TAINTWATCH_PIPE_MODE")}
		main()
		return
	}
	for mode, want := range map[string]int{"open": 0, "closed": 2} {
		postHome(t)
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^TestClosedStdoutPipe$")
		cmd.Env = append(os.Environ(), "TAINTWATCH_PIPE_CHILD=1", "TAINTWATCH_PIPE_MODE="+mode)
		cmd.Stdin = strings.NewReader(prePayload("Bash", `{"command":"taintwatch clear --reason x"}`))
		cmd.Stdout = w
		_ = cmd.Run()
		w.Close()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("%s: exit %d (%s), want %d", mode, got, cmd.ProcessState, want)
		}
	}
}
