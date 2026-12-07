package connectorhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsBestEffortCleanupPinsOnlyItsRootHandle(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "root")
	command := exec.Command(os.Args[0], "__guard_leaf", marker)
	configureGuardChild(command, "best-effort")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	pid := waitForTestPID(t, marker)
	parentGone := make(chan struct{})
	close(parentGone)
	if _, err := superviseGuardTree(command, parentGone, "best-effort"); err != nil {
		t.Fatal(err)
	}
	if processRunning(pid) {
		t.Fatal("original root process handle was not terminated")
	}
	// This test covers the original root handle, not descendant termination.
}

func TestWindowsExecutionGuardWitnessRequiresEmptyJob(t *testing.T) {
	if guardCleanupMethod() != "verified" {
		t.Fatal("native Job Object accounting verification requires an available Job Object")
	}
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	markers := filepath.Join(t.TempDir(), "job-tree")
	command := exec.Command(os.Args[0], "__guard_tree", markers)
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
	var tree []int
	for _, suffix := range []string{".root", ".branch", ".leaf"} {
		tree = append(tree, waitForTestPID(t, markers+suffix))
	}
	if err := execution.stop(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("guard did not settle Job Object cancellation")
	}
	if err := store.verifyExecutionStopped(execution.record); err != nil {
		t.Fatal(err)
	}
	for _, pid := range tree {
		if processRunning(pid) {
			t.Fatalf("stopped Job Object witness while descendant %d remained active", pid)
		}
	}
}
