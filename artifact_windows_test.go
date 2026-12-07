package connectorhost

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsStagePublishesInspectedBytesWithoutDeleteSharing(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	started := filepath.Join(t.TempDir(), "started")
	release := filepath.Join(t.TempDir(), "release")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_STARTED_PATH", started)
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_CONTINUE_PATH", release)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type result struct {
		record ConnectorRecord
		err    error
	}
	done := make(chan result, 1)
	go func() {
		record, err := NewArtifactInstaller(store, nil).StageLocal(ctx, LocalArtifactInput{InstallationID: inventoryID, SourcePath: os.Args[0]})
		done <- result{record: record, err: err}
	}()
	waitForTestPID(t, started)
	store.mu.RLock()
	execution := store.state.Executions[executionKey(inventoryID, "inspection")]
	store.mu.RUnlock()
	name, err := windows.UTF16PtrFromString(execution.Executable)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(reader)
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case staged := <-done:
		if staged.err != nil {
			t.Fatalf("publish inspected image with a read-only sharing handle: %v", staged.err)
		}
		for _, path := range []string{execution.Executable, store.Executable(staged.record)} {
			if err := verifyArtifactFile(path, staged.record.ActiveDigest); err != nil {
				t.Fatalf("inspected or selected bytes differ: %v", err)
			}
		}
		if err := store.verifyExecutionStopped(execution); err != nil {
			t.Fatalf("publication bypassed verified inspection cleanup: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("publication blocked on DELETE sharing")
	}
}
