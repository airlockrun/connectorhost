package connectorhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalInstallBypassesRemoteAccessAndUpdatePreservesSettings(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "instance")
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SetAccessMode(AccessNone); err != nil {
		t.Fatal(err)
	}
	host := newTestHost(store, nil)
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	response, err := host.LocalInstall(ctx, LocalInstallRequest{SourcePath: executable, DisplayName: "Local helper", Settings: json.RawMessage(`{"value":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.InstallLocal(ctx, LocalArtifactInput{InstallationID: response.InstallationID, SourcePath: executable}, true); err != nil {
		t.Fatal(err)
	}
	record, exists := store.Connector(response.InstallationID)
	if !exists || string(record.Settings) != `{"value":1}` || record.DisplayName != "Local helper" || record.PreviousDigest == "" {
		t.Fatalf("updated record = %+v, exists = %t", record, exists)
	}
	if err := host.Rollback(ctx, response.InstallationID); err != nil {
		t.Fatal(err)
	}
	removeErr := host.Remove(ctx, response.InstallationID)
	if guardCleanupMethod() == "best-effort" {
		if !errors.Is(removeErr, ErrProcessCleanupUncertain) {
			t.Fatalf("removal accepted unverified inspection evidence: %v", removeErr)
		}
		if _, exists := store.Connector(response.InstallationID); !exists {
			t.Fatal("uncertain removal discarded the installation")
		}
	} else if removeErr != nil {
		t.Fatal(removeErr)
	} else if _, exists := store.Connector(response.InstallationID); exists {
		t.Fatal("removed connector remains in state")
	}
	stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := host.Close(stopCtx); err != nil {
		t.Fatal(err)
	}
}

func TestLocalInstallRejectsDigestMismatch(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(filepath.Join(t.TempDir(), "instance"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := newTestHost(store, nil)
	_, err = host.LocalInstall(t.Context(), LocalInstallRequest{InstallationID: "mismatch-id", SourcePath: executable, ExpectedSHA256: strings.Repeat("0", 64)})
	if err == nil || len(store.Connectors()) != 0 {
		t.Fatalf("digest mismatch error = %v, connectors = %d", err, len(store.Connectors()))
	}
	if _, statErr := os.Stat(filepath.Join(store.root, "connectors", "mismatch-id")); !os.IsNotExist(statErr) {
		t.Fatalf("failed staging directory remains: %v", statErr)
	}
}

func TestFailedCandidateRemainsDurablySelectedAndHeld(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	store, err := OpenStore(filepath.Join(t.TempDir(), "instance"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := newTestHost(store, nil)
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_READINESS", "fail")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = host.LocalInstall(ctx, LocalInstallRequest{SourcePath: executable, ExpectedSHA256: hex.EncodeToString(digest[:])})
	if err == nil {
		t.Fatal("unhealthy candidate installed")
	}
	if connectors := store.Connectors(); len(connectors) != 1 || !held(connectors[0]) || connectors[0].ActiveDigest != hex.EncodeToString(digest[:]) || connectors[0].Activation.Observation.CandidateProcess != "stopped" || connectors[0].Activation.Observation.Stage != "readiness" {
		t.Fatalf("failed candidate not retained with verified cleanup and a recovery hold: %+v", connectors)
	}
	statuses, err := host.LocalStatuses("")
	if err != nil || len(statuses) != 1 || statuses[0].Activation.Stage != "readiness" {
		t.Fatalf("public readiness failure stage = %+v, %v", statuses, err)
	}
}

func TestDigestPinnedStartRequiresIntentAndRetainsSettingsAcrossRestart(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_READINESS", "fail")
	record := stageSupervisorTestConnector(t, store, inventoryID, json.RawMessage(`{"retained":"private-setting"}`))
	host := newTestHost(store, nil)
	if err := host.activate(t.Context(), record, "install", nil); err == nil {
		t.Fatal("fixture did not fail readiness")
	}
	failed, ok := store.Connector(inventoryID)
	if !ok || !held(failed) {
		t.Fatal("failed selected candidate lacks durable hold")
	}
	executionID := store.state.Executions[executionKey(inventoryID, "runtime")].ID
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host = newTestHost(store, nil)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := host.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	if err := host.supervisor.StartAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if store.state.Executions[executionKey(inventoryID, "runtime")].ID != executionID {
		t.Fatal("daemon restart automatically retried held executable")
	}
	wrong := strings.Repeat("f", 64)
	if wrong == failed.ActiveDigest {
		wrong = strings.Repeat("e", 64)
	}
	if err := host.LocalStart(t.Context(), LocalStartRequest{InstallationID: inventoryID, ExpectedSHA256: wrong}); err == nil {
		t.Fatal("digest mismatch authorized a start")
	}
	if store.state.Executions[executionKey(inventoryID, "runtime")].ID != executionID {
		t.Fatal("digest mismatch ran native code")
	}
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_READINESS", "")
	if err := host.LocalStart(t.Context(), LocalStartRequest{InstallationID: inventoryID, ExpectedSHA256: failed.ActiveDigest}); err != nil {
		t.Fatal(err)
	}
	started, ok := store.Connector(inventoryID)
	if !ok || held(started) || started.Activation.Observation.Kind != "start" || started.Activation.Observation.Phase != "succeeded" || !bytes.Equal(started.Settings, failed.Settings) {
		t.Fatalf("intentional start changed settings or failed to settle: %+v", started)
	}
	if store.state.Executions[executionKey(inventoryID, "runtime")].ID == executionID {
		t.Fatal("intentional start did not create a new owned execution")
	}
}

func TestInvalidLocalInstallIDDoesNotRemoveConnectorDirectory(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "instance"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	marker := filepath.Join(store.root, "connectors", "keep", "marker")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = newTestHost(store, nil).InstallLocal(t.Context(), LocalArtifactInput{InstallationID: "", SourcePath: "/missing"}, false)
	if err == nil {
		t.Fatal("empty installation ID accepted")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("invalid install removed connector directory: %v", err)
	}
}
