package connectorhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

func TestWindowsShellCancellationTerminatesJobBeforeDrainingOutput(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	marker := filepath.Join(t.TempDir(), "tree")
	done := make(chan error, 1)
	go func() {
		_, err := ExecuteShell(ctx, protocol.ShellInput{Command: os.Args[0], Arguments: []string{"__guard_tree", marker}}, func(int) error { return nil })
		done <- err
	}()
	var pids []int
	for _, suffix := range []string{".root", ".branch", ".leaf"} {
		pids = append(pids, waitForTestPID(t, marker+suffix))
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shell cancellation blocked draining descendant output pipes")
	}
	for _, pid := range pids {
		waitForStoppedTestProcess(t, pid)
	}
}
