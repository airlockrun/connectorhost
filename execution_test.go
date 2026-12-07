package connectorhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

func TestBestEffortAttemptNeverAutomaticallyClearsFailureHold(t *testing.T) {
	for _, phase := range []string{"failed", "interrupted"} {
		t.Run(phase, func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			record := store.newActivation(inventoryTestRecord(inventoryID), "start", nil)
			record.Activation.Observation.Phase = phase
			record.Activation.Observation.Stage = "cleanup"
			record.Activation.Observation.BestEffortCleanup = true
			record.Activation.Observation.OldProcess = "unknown"
			record.Activation.Observation.CandidateProcess = "unknown"
			record.Activation.Observation.SettledAt = time.Now().UTC()
			record.Activation.Observation.Error = "cleanup remains unverified"
			if err := store.PutLocalConnector(record); err != nil {
				t.Fatal(err)
			}
			boot, err := guardBootID()
			if err != nil {
				t.Fatal(err)
			}
			execution := ExecutionRecord{ID: otherInventoryID, InstallationID: inventoryID, Purpose: "runtime", BootID: boot, GuardPID: os.Getpid(), GuardIdentity: "exact-birth", Armed: true, Executable: os.Args[0], CleanupMethod: "best-effort", CleanupAttempted: true}
			if err := os.MkdirAll(filepath.Dir(store.executionPath(execution.ID)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := writeExecutionRecord(store.executionPath(execution.ID), execution); err != nil {
				t.Fatal(err)
			}
			store.mu.Lock()
			store.state.Executions = map[string]ExecutionRecord{executionKey(inventoryID, "runtime"): execution}
			err = store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			supervisor := NewSupervisor(store, nil)
			defer supervisor.Close(context.Background())
			if err := supervisor.StartAll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := supervisor.StartFailure(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := supervisor.Start(t.Context(), inventoryID); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("automatic start bypassed hold: %v", err)
			}
			current, _ := store.Connector(inventoryID)
			if !held(current) || current.Activation.Observation != record.Activation.Observation || store.state.Executions[executionKey(inventoryID, "runtime")].ID != execution.ID || len(supervisor.children) != 0 {
				t.Fatal("automatic recovery consumed exact attempt evidence or released the hold")
			}
			if err := protocol.ValidateActivationObservation(current.Activation.Observation, current.ActiveDigest); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCleanupReceiptPolicyNeverRelaxesVerifiedExecution(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	boot, err := guardBootID()
	if err != nil {
		t.Fatal(err)
	}
	base := ExecutionRecord{ID: inventoryID, InstallationID: otherInventoryID, Purpose: "runtime", BootID: boot, GuardPID: os.Getpid(), GuardIdentity: "exact-birth", Armed: true, Executable: os.Args[0], CleanupMethod: "best-effort"}
	if err := os.MkdirAll(filepath.Dir(store.executionPath(base.ID)), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		change      func(*ExecutionRecord, *ExecutionRecord)
		intentional bool
		valid       bool
	}{
		{"automatic refuses attempt", func(e, a *ExecutionRecord) { a.CleanupAttempted = true }, false, false},
		{"intentional exact attempt", func(e, a *ExecutionRecord) { a.CleanupAttempted = true }, true, true},
		{"unfinished attempt", func(e, a *ExecutionRecord) {}, true, false},
		{"failed attempt", func(e, a *ExecutionRecord) { a.CleanupAttempted = true; a.Error = "cleanup failed" }, true, false},
		{"foreign PID birth", func(e, a *ExecutionRecord) { a.CleanupAttempted = true; a.GuardIdentity = "reused-pid" }, true, false},
		{"foreign executable", func(e, a *ExecutionRecord) { a.CleanupAttempted = true; a.Executable += ".other" }, true, false},
		{"foreign operation", func(e, a *ExecutionRecord) { a.CleanupAttempted = true; a.ID = otherInventoryID }, true, false},
		{"best-effort cannot claim stopped", func(e, a *ExecutionRecord) { a.CleanupAttempted = true; a.Stopped = true }, true, false},
		{"verified requires proof even intentionally", func(e, a *ExecutionRecord) {
			e.CleanupMethod = "verified"
			a.CleanupMethod = "verified"
			a.CleanupAttempted = true
		}, true, false},
		{"verified exact proof", func(e, a *ExecutionRecord) {
			e.CleanupMethod = "verified"
			a.CleanupMethod = "verified"
			a.Stopped = true
		}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			expected, actual := base, base
			test.change(&expected, &actual)
			if err := writeExecutionRecord(store.executionPath(expected.ID), actual); err != nil {
				t.Fatal(err)
			}
			err := store.verifyExecutionCleanup(expected, test.intentional)
			if (err == nil) != test.valid || err != nil && !errors.Is(err, ErrProcessCleanupUncertain) {
				t.Fatalf("valid=%t: %v", test.valid, err)
			}
		})
	}
}

func TestWaitCleanupRetainsExactWitnessFailureOnCancellation(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	boot, err := guardBootID()
	if err != nil {
		t.Fatal(err)
	}
	record := ExecutionRecord{ID: inventoryID, InstallationID: otherInventoryID, Purpose: "runtime", BootID: boot, GuardPID: os.Getpid(), GuardIdentity: "exact-birth", Armed: true, Executable: os.Args[0], CleanupMethod: "best-effort", Error: "native cleanup failed"}
	if err := os.MkdirAll(filepath.Dir(store.executionPath(record.ID)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeExecutionRecord(store.executionPath(record.ID), record); err != nil {
		t.Fatal(err)
	}
	execution := ownedExecution{store: store, record: record}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = execution.waitCleanup(ctx, true)
	if !errors.Is(err, ErrProcessCleanupUncertain) || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), record.Error) {
		t.Fatalf("cleanup wait lost its exact failure: %v", err)
	}
}

func runExecutionTestHelper(arguments []string) (bool, int) {
	if len(arguments) < 2 {
		return false, 0
	}
	writePID := func(path string, pid int) {
		if err := os.WriteFile(path, []byte(strconv.Itoa(pid)), 0o600); err != nil {
			panic(err)
		}
	}
	forever := func() {
		for {
			time.Sleep(time.Hour)
		}
	}
	switch arguments[0] {
	case "__guard_leaf":
		writePID(arguments[1], os.Getpid())
		forever()
	case "__guard_branch":
		child := exec.Command(os.Args[0], "__guard_leaf", arguments[1]+".leaf")
		configureGuardTestEscape(child)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		_ = child.Process.Release()
		writePID(arguments[1]+".branch", os.Getpid())
		forever()
	case "__guard_tree":
		child := exec.Command(os.Args[0], "__guard_branch", arguments[1])
		configureGuardTestEscape(child)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		_ = child.Process.Release()
		writePID(arguments[1]+".root", os.Getpid())
		forever()
	case "__guard_daemon":
		if len(arguments) != 4 {
			return true, 1
		}
		store, err := OpenStore(arguments[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		defer store.Close()
		command := exec.Command(os.Args[0], "__guard_tree", arguments[2])
		command.Stdout, command.Stderr = io.Discard, os.Stderr
		execution, err := store.prepareExecution(command, inventoryID, "runtime", true)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		input, err := command.StdinPipe()
		if err != nil {
			return true, 1
		}
		defer input.Close()
		if err := command.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		writePID(arguments[2]+".guard", command.Process.Pid)
		switch arguments[3] {
		case "prepared":
		case "armed":
			err = execution.arm(command)
		case "running":
			err = execution.started(command, input)
		default:
			return true, 1
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		if err := os.WriteFile(filepath.Join(arguments[1], "daemon-ready"), []byte(execution.record.ID), 0o600); err != nil {
			return true, 1
		}
		forever()
	default:
		return false, 0
	}
	return true, 0
}

func guardedTestStopContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}
