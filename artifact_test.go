package connectorhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

func TestCopyInspectionArtifactPreservesActualInspectedBytes(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "inspected"), filepath.Join(root, "selected")
	body := []byte("retained executable evidence")
	if err := os.WriteFile(source, body, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyInspectionArtifact(source, destination); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	for _, path := range []string{source, destination} {
		if err := verifyArtifactFile(path, hex.EncodeToString(digest[:])); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyInspectionArtifact(source, destination); !errors.Is(err, os.ErrExist) {
		t.Fatalf("copy overwrote an existing artifact: %v", err)
	}
	actual, err := os.ReadFile(source)
	if err != nil || string(actual) != string(body) {
		t.Fatalf("copy failure discarded inspected evidence: %q, %v", actual, err)
	}
}

func TestStageLocalRetainsActualExecutableAfterGuardDeath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real Linux guard-death reproduction")
	}
	root := t.TempDir()
	store, err := OpenStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	source := filepath.Join(root, "candidate.sh")
	body := []byte("#!/bin/sh\nkill -KILL \"$PPID\"\nexit 1\n")
	if err := os.WriteFile(source, body, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = NewArtifactInstaller(store, nil).StageLocal(t.Context(), LocalArtifactInput{InstallationID: inventoryID, SourcePath: source})
	if !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("inspection did not reproduce uncertain guard cleanup: %v", err)
	}
	inspection := store.state.Inspections[inventoryID]
	execution := store.state.Executions[executionKey(inventoryID, "inspection")]
	assertRetained := func() {
		t.Helper()
		actual, err := os.ReadFile(execution.Executable)
		if err != nil || string(actual) != string(body) {
			t.Fatalf("actual inspected executable lost: %q, %v", actual, err)
		}
		if got := store.state.Inspections[inventoryID]; got != inspection || got.OperationID == "" || got.Error == "" {
			t.Fatalf("exact failed inspection intent changed: %+v", got)
		}
		if got := store.state.Executions[executionKey(inventoryID, "inspection")]; got.ID != execution.ID || !got.Armed {
			t.Fatalf("exact execution identity lost: %+v", got)
		}
	}
	assertRetained()
	host := newTestHost(store, nil)
	host.cleanupStagingFailure(inventoryID, ConnectorRecord{}, false)
	host.CleanupStaging()
	assertRetained()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	host = newTestHost(store, nil)
	host.CleanupStaging()
	assertRetained()
	if _, err := host.InstallLocal(t.Context(), LocalArtifactInput{InstallationID: inventoryID, SourcePath: source}, false); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("retry bypassed uncertain inspection hold: %v", err)
	}
	assertRetained()
}

func TestRemoteArtifactRejectsInvalidStorageOriginsBeforeDownload(t *testing.T) {
	tests := []struct {
		name    string
		origins []string
	}{
		{name: "malformed", origins: []string{"://storage.example"}},
		{name: "duplicate", origins: []string{"https://storage.example", "https://storage.example"}},
		{name: "non-HTTPS", origins: []string{"http://storage.example"}},
		{name: "oversized origin", origins: []string{"https://" + strings.Repeat("a", protocol.MaxHostStorageOriginBytes) + ".example"}},
		{name: "too many origins", origins: make([]string, protocol.MaxHostStorageOrigins+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				requests.Add(1)
			}))
			defer server.Close()
			store, err := OpenStore(filepath.Join(t.TempDir(), "instance"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			input := protocol.ConnectorArtifactInput{
				InstallationID: inventoryID,
				URL:            server.URL + "/connector",
				Filename:       "connector",
				SHA256:         strings.Repeat("a", 64),
				SizeBytes:      1,
				StorageOrigins: test.origins,
			}
			if _, err := NewArtifactInstaller(store, server.Client()).Stage(t.Context(), input, nil); err == nil {
				t.Fatal("invalid storage origins accepted")
			}
			if requests.Load() != 0 {
				t.Fatalf("artifact was downloaded %d times", requests.Load())
			}
			if _, err := os.Stat(filepath.Join(store.root, "connectors", inventoryID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("artifact staging directory exists: %v", err)
			}
		})
	}
}

func TestManifestInspectionTerminatesInheritedPipeDescendant(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(t.TempDir(), "manifest-descendant.pid")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_DESCENDANT_PATH", pidPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	if _, err := inspectTestManifest(t, ctx, executable); err != nil {
		t.Fatal(err)
	}
	// Race-instrumented helper processes each include an exit flush delay.
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("manifest inspection waited on inherited pipe for %s", elapsed)
	}
	waitForStoppedTestProcess(t, waitForTestPID(t, pidPath))
}

func TestManifestInspectionAcceptsSettingJSONName(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := inspectTestManifest(t, t.Context(), executable)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Settings) != 1 || manifest.Settings[0].JSONName != "broker.url" {
		t.Fatalf("manifest settings = %+v", manifest.Settings)
	}
}

func TestManifestTargetRequiresSupportedHostedChildProtocol(t *testing.T) {
	manifest := helperManifest()
	manifest.Features = []string{"hosted-child-v1"}
	if err := validateManifestTarget(manifest); err == nil || !strings.Contains(err.Error(), protocol.FeatureHostedChildV2) {
		t.Fatalf("validateManifestTarget() error = %v", err)
	}
}

func TestManifestInspectionTimeoutHonorsDeadline(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_HANG", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	started := time.Now()
	_, err = inspectTestManifest(t, ctx, executable)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("manifest timeout error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("manifest timeout returned after %s", elapsed)
	}
}

func TestManifestInspectionCancellationTerminatesStartedDescendant(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(t.TempDir(), "manifest-descendant.pid")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_DESCENDANT_PATH", pidPath)
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_HANG", "1")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	done := make(chan error, 1)
	go func() {
		_, err := inspectManifest(ctx, executable, store, inventoryID)
		done <- err
	}()
	pid := waitForTestPID(t, pidPath)
	started := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("manifest cancellation = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("manifest cancellation did not settle")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("manifest cancellation returned after %s", elapsed)
	}
	waitForStoppedTestProcess(t, pid)
}

func TestManifestInspectionBoundsOutput(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_OVERFLOW", "1")
	if _, err := inspectTestManifest(t, t.Context(), executable); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized manifest error = %v", err)
	}
}

func inspectTestManifest(t *testing.T, ctx context.Context, executable string) (protocol.Manifest, error) {
	t.Helper()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	return inspectManifest(ctx, executable, store, inventoryID)
}

func waitForStoppedTestProcess(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for processRunning(pid) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if processRunning(pid) {
		t.Fatalf("contained descendant %d remains running", pid)
	}
}
