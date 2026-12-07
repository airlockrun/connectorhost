package connectorhost

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func configureGuardTestEscape(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func TestExecutionGuardCrashBoundariesAndEscapedDescendants(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
	for _, phase := range []string{"prepared", "armed", "running"} {
		t.Run(phase, func(t *testing.T) {
			root := t.TempDir()
			markers := filepath.Join(t.TempDir(), "tree")
			command := exec.Command(os.Args[0], "__guard_daemon", root, markers, phase)
			command.Stdout = io.Discard
			command.Stderr = os.Stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			defer command.Process.Kill()
			waitForTestFile(t, filepath.Join(root, "daemon-ready"))
			guardPID := waitForTestPID(t, markers+".guard")
			var tree []int
			if phase == "running" {
				for _, suffix := range []string{".root", ".branch", ".leaf"} {
					tree = append(tree, waitForTestPID(t, markers+suffix))
				}
			}
			if err := command.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = command.Wait()
			store, err := OpenStore(root)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			ctx, cancel := guardedTestStopContext()
			defer cancel()
			if err := store.verifyInstallationCleanup(ctx, inventoryID, false); err != nil {
				t.Fatal(err)
			}
			for _, pid := range tree {
				waitForStoppedTestProcess(t, pid)
			}
			var status unix.WaitStatus
			for {
				pid, err := unix.Wait4(guardPID, &status, unix.WNOHANG, nil)
				if err != nil {
					t.Fatal(err)
				}
				if pid == guardPID {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("guard did not exit after verified cleanup")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if phase != "running" {
				if _, err := os.Stat(markers + ".root"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("native code ran before durable gate: %v", err)
				}
			}
			// Reopen again: termination proof must come from persisted identity and
			// the exact guard witness, not this Store's process memory.
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = OpenStore(root)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if err := store.verifyInstallationCleanup(ctx, inventoryID, false); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExecutionWitnessIdentityAndPIDReuseProtection(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	boot, err := guardBootID()
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewInstallationID()
	if err != nil {
		t.Fatal(err)
	}
	expected := ExecutionRecord{ID: id, InstallationID: inventoryID, Purpose: "runtime", BootID: boot, GuardPID: os.Getpid(), GuardIdentity: "original-birth", Armed: true, Executable: os.Args[0], CleanupMethod: "verified"}
	if err := os.MkdirAll(filepath.Dir(store.executionPath(id)), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*ExecutionRecord)
		clean  bool
	}{
		{"missing proof", func(record *ExecutionRecord) {}, false},
		{"reused pid identity", func(record *ExecutionRecord) { record.GuardIdentity = "different-birth"; record.Stopped = true }, false},
		{"foreign operation", func(record *ExecutionRecord) { record.ID = "different-operation"; record.Stopped = true }, false},
		{"exact stopped receipt", func(record *ExecutionRecord) { record.Stopped = true }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			actual := expected
			test.change(&actual)
			if err := writeExecutionRecord(store.executionPath(id), actual); err != nil {
				t.Fatal(err)
			}
			err := store.verifyExecutionStopped(expected)
			if (err == nil) != test.clean {
				t.Fatalf("cleanup=%v, expected clean=%t", err, test.clean)
			}
		})
	}
	if err := signalGuardChild(os.Getpid()); err == nil {
		t.Fatal("non-child/reused PID accepted as an owned descendant")
	}
	if !processRunning(os.Getpid()) {
		t.Fatal("unrelated live process was signalled")
	}
	expected.BootID = "another-kernel-boot"
	if err := store.verifyExecutionStopped(expected); err != nil {
		t.Fatal("kernel reboot boundary not accepted", err)
	}
}

func TestExecutionGuardCancellationWaitsForEscapedTree(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	markers := filepath.Join(t.TempDir(), "cancel-tree")
	command := exec.Command(os.Args[0], "__guard_tree", markers)
	command.Stdout = io.Discard
	command.Stderr = os.Stderr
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
	ctx, cancel := guardedTestStopContext()
	defer cancel()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("guard cancellation did not settle")
	}
	if err := store.verifyExecutionStopped(execution.record); err != nil {
		t.Fatal(err)
	}
	for _, pid := range tree {
		waitForStoppedTestProcess(t, pid)
	}
}

func TestExecutionGuardDeathRetainsUncertaintyWithoutLaunching(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
	root := t.TempDir()
	markers := filepath.Join(t.TempDir(), "uncertain-tree")
	daemon := exec.Command(os.Args[0], "__guard_daemon", root, markers, "running")
	daemon.Stdout = io.Discard
	daemon.Stderr = os.Stderr
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	defer daemon.Process.Kill()
	waitForTestFile(t, filepath.Join(root, "daemon-ready"))
	guardPID := waitForTestPID(t, markers+".guard")
	var tree []int
	for _, suffix := range []string{".root", ".branch", ".leaf"} {
		tree = append(tree, waitForTestPID(t, markers+suffix))
	}
	fd, err := unix.PidfdOpen(guardPID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	if err := daemon.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = daemon.Wait()
	var status unix.WaitStatus
	if _, err := unix.Wait4(guardPID, &status, 0, nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		// Only this fixture's adopted direct children are targeted. Reap each
		// parent before addressing its newly adopted escaped descendants.
		for _, pid := range tree {
			if err := signalGuardChild(pid); err != nil {
				t.Error(err)
				continue
			}
			if _, err := unix.Wait4(pid, &status, 0, nil); err != nil {
				t.Error(err)
			}
		}
	}()
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if err := store.verifyInstallationCleanup(ctx, inventoryID, false); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("lost guard was accepted as cleanup proof: %v", err)
	}
	candidate := exec.Command(os.Args[0], "__guard_leaf", markers+".forbidden")
	if _, err := store.prepareExecution(candidate, inventoryID, "runtime", true); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("uncertain execution authorized a replacement: %v", err)
	}
	if _, err := os.Stat(markers + ".forbidden"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement executed: %v", err)
	}
	for _, pid := range tree {
		if !processRunning(pid) {
			t.Fatalf("empty supervision state falsely implied child %d stopped", pid)
		}
	}
}

func TestBestEffortGroupCleanupCannotProveEscapedDescendantsStopped(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
	markers := filepath.Join(t.TempDir(), "escaped")
	command := exec.Command(os.Args[0], "__guard_tree", markers)
	configureGuardChild(command, "best-effort")
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	root := waitForTestPID(t, markers+".root")
	branch := waitForTestPID(t, markers+".branch")
	leaf := waitForTestPID(t, markers+".leaf")
	defer func() {
		var status unix.WaitStatus
		for _, pid := range []int{branch, leaf} {
			if err := signalGuardChild(pid); err != nil {
				t.Error(err)
				continue
			}
			if _, err := unix.Wait4(pid, &status, 0, nil); err != nil {
				t.Error(err)
			}
		}
	}()
	parentGone := make(chan struct{})
	close(parentGone)
	if _, err := superviseGuardTree(command, parentGone, "best-effort"); err != nil {
		t.Fatal(err)
	}
	if processRunning(root) || !processRunning(branch) || !processRunning(leaf) {
		t.Fatal("fallback must stop its pinned root while retaining honest escaped-descendant uncertainty")
	}
}

func TestBestEffortReceiptRequiresIntentionalRecoveryAndExactIdentity(t *testing.T) {
	markers := filepath.Join(t.TempDir(), "best-effort")
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	boot, err := guardBootID()
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewInstallationID()
	if err != nil {
		t.Fatal(err)
	}
	expected := ExecutionRecord{ID: id, InstallationID: inventoryID, Purpose: "runtime", BootID: boot, GuardPID: os.Getpid(), GuardIdentity: "exact-birth", Armed: true, Executable: os.Args[0], CleanupMethod: "best-effort"}
	actual := expected
	actual.CleanupAttempted = true
	if err := os.MkdirAll(filepath.Dir(store.executionPath(id)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeExecutionRecord(store.executionPath(id), actual); err != nil {
		t.Fatal(err)
	}
	if err := store.verifyExecutionStopped(expected); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("best-effort attempt fabricated stopped proof: %v", err)
	}
	if err := store.verifyExecutionCleanup(expected, true); err != nil {
		t.Fatalf("intentional recovery rejected exact best-effort receipt: %v", err)
	}
	store.mu.Lock()
	store.state.Executions = map[string]ExecutionRecord{executionKey(inventoryID, "runtime"): expected}
	err = store.saveLocked()
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	automatic := exec.Command(os.Args[0], "__guard_leaf", markers+".automatic")
	if _, err := store.prepareExecution(automatic, inventoryID, "runtime", false); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("automatic replacement accepted best-effort uncertainty: %v", err)
	}
	intentional := exec.Command(os.Args[0], "__guard_leaf", markers+".intentional")
	next, err := store.prepareExecution(intentional, inventoryID, "runtime", true)
	if err != nil {
		t.Fatal(err)
	}
	next.close()
	if next.record.CleanupMethod != guardCleanupMethod() {
		t.Fatal("new execution did not prefer current verified platform capability")
	}
	actual.GuardIdentity = "reused-pid"
	if err := writeExecutionRecord(store.executionPath(id), actual); err != nil {
		t.Fatal(err)
	}
	if err := store.verifyExecutionCleanup(expected, true); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("best-effort recovery accepted a foreign process identity: %v", err)
	}
}
