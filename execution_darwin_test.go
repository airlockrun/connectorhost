package connectorhost

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDarwinGuardSettlesExitedRootWithoutLiveGroupMembers(t *testing.T) {
	for _, code := range []int{0, 7} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			command := exec.Command("/bin/sh", "-c", "exit "+strconv.Itoa(code))
			command.Stdout, command.Stderr = io.Discard, io.Discard
			configureGuardChild(command, "best-effort")
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			actual, err := superviseGuardTree(command, make(chan struct{}), "best-effort")
			if err != nil || actual != code {
				t.Fatalf("exit = %d, %v; want %d", actual, err, code)
			}
		})
	}
}

func TestDarwinGuardCancellationCanOverlapRootExit(t *testing.T) {
	for index := range 20 {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			command := exec.Command("/bin/sh", "-c", "exit 0")
			command.Stdout, command.Stderr = io.Discard, io.Discard
			configureGuardChild(command, "best-effort")
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if command.ProcessState == nil {
					_ = command.Process.Kill()
					_ = command.Wait()
				}
			}()
			parentGone := make(chan struct{})
			close(parentGone)
			code, err := superviseGuardTree(command, parentGone, "best-effort")
			if err != nil || command.ProcessState == nil || code != 0 && code != -1 {
				t.Fatalf("overlapping exit/cancellation = %d, %v", code, err)
			}
		})
	}
}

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
	witness, err := readExecutionRecord(store.executionPath(execution.record.ID))
	if err != nil || witness.Stopped || !witness.CleanupAttempted || witness.CleanupMethod != "best-effort" {
		t.Fatalf("incorrect cleanup assurance: %+v, %v", witness, err)
	}
	if err := store.verifyExecutionStopped(execution.record); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("process-group cleanup fabricated descendant proof: %v", err)
	}
	if err := store.verifyExecutionCleanup(execution.record, true); err != nil {
		t.Fatalf("intentional recovery rejected exact best-effort attempt: %v", err)
	}
	if _, err := store.prepareExecution(exec.Command(os.Args[0]), inventoryID, "runtime", false); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("automatic replacement accepted uncertain descendants: %v", err)
	}
}

func TestDarwinStageRetainsExactInspectedExecutableOnSuccess(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	record, err := NewArtifactInstaller(store, nil).StageLocal(t.Context(), LocalArtifactInput{InstallationID: inventoryID, SourcePath: os.Args[0]})
	if err != nil {
		t.Fatal(err)
	}
	inspection := store.state.Inspections[inventoryID]
	execution := store.state.Executions[executionKey(inventoryID, "inspection")]
	witness, err := readExecutionRecord(store.executionPath(execution.ID))
	if err != nil || witness.Stopped || !witness.CleanupAttempted || witness.Error != "" || witness.CleanupMethod != "best-effort" {
		t.Fatalf("successful inspection requires a completed best-effort attempt, not stopped proof: %+v, %v", witness, err)
	}
	if err := store.verifyExecutionCleanup(execution, true); err != nil {
		t.Fatal(err)
	}
	if err := store.verifyExecutionStopped(execution); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("successful inspection fabricated verified cleanup: %v", err)
	}
	for _, path := range []string{execution.Executable, store.Executable(record)} {
		if err := verifyArtifactFile(path, record.ActiveDigest); err != nil {
			t.Fatalf("actual inspected or selected bytes lost: %v", err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	newTestHost(store, nil).CleanupStaging()
	if err := verifyArtifactFile(execution.Executable, record.ActiveDigest); err != nil {
		t.Fatalf("reopened cleanup discarded unverified inspected executable: %v", err)
	}
	if store.state.Inspections[inventoryID] != inspection {
		t.Fatal("reopened cleanup replaced the exact inspection intent")
	}
}
