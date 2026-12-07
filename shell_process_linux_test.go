package connectorhost

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestInterruptedShellDoesNotSignalAnUnverifiedProcessGroup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "unrelated")
	command := exec.Command(os.Args[0], "__guard_leaf", marker)
	configureGuardTestEscape(command)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	pid := waitForTestPID(t, marker)
	if err := terminateInterruptedShell(pid); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("unverified process cleanup = %v", err)
	}
	if !processRunning(pid) {
		t.Fatal("unrelated process group was signalled using a reused journal PID")
	}
}
