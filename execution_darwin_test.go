package connectorhost

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestDarwinExecutionGuardReportsBestEffortInsteadOfStoppedProof(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	marker := filepath.Join(t.TempDir(), "root")
	command := exec.Command(os.Args[0], "__guard_leaf", marker)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	execution, err := store.prepareExecution(command, inventoryID, "runtime", true)
	if err != nil {
		t.Fatal(err)
	}
	defer execution.close()
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if err := execution.started(command, input); err != nil {
		t.Fatal(err)
	}
	pid := waitForTestPID(t, marker)
	if err := execution.stop(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("guard did not settle best-effort cancellation")
	}
	if processRunning(pid) {
		t.Fatal("pinned direct root remained alive after cancellation")
	}
	if err := store.verifyExecutionStopped(execution.record); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("process-group cleanup fabricated descendant proof: %v", err)
	}
	if err := store.verifyExecutionCleanup(execution.record, true); err != nil {
		t.Fatalf("intentional recovery rejected exact best-effort receipt: %v", err)
	}
}
