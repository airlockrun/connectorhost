package connectorhost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

func TestSyncAdvertisesManagementProtocol(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := newTestHost(store, nil)
	request := host.syncRequest()
	if request.Host.ProtocolVersion != 2 {
		t.Fatalf("host management version = %d", request.Host.ProtocolVersion)
	}
	if err := protocol.ValidateHostSyncRequest(request); err != nil {
		t.Fatal(err)
	}
}

func TestManagementSurvivesSessionReconnect(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(t.TempDir(), "release-shell")
	input, err := json.Marshal(protocol.ShellInput{Command: executable, Environment: map[string]string{"AIRLOCK_CONNECTOR_HOST_TEST_SHELL_GATE": gate}, MaxOutputBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	var delivered atomic.Bool
	synced := make(chan struct{}, 10)
	completed := make(chan protocol.HostManagementCompletion, 10)
	server := controlTestServer(t, func(m protocol.HostMessage) protocol.HostMessage {
		switch {
		case m.Sync != nil:
			if m.Sync.Host.ProtocolVersion != 2 {
				t.Errorf("WSS synchronization version = %d, want management V2", m.Sync.Host.ProtocolVersion)
			}
			synced <- struct{}{}
			return protocol.HostMessage{Synced: &protocol.HostSyncResponse{HostID: "host", HeartbeatSeconds: 20}}
		case m.Demand != nil:
			if delivered.CompareAndSwap(false, true) {
				return protocol.HostMessage{Work: &protocol.HostWork{Kind: protocol.HostWorkShell, ManagementJob: &protocol.HostManagementJob{JobID: "shell", AttemptToken: "attempt", Input: input, Deadline: time.Now().Add(30 * time.Second)}}}
			}
			time.Sleep(10 * time.Millisecond)
		case m.ManagementCompletion != nil:
			completed <- *m.ManagementCompletion
		}
		return protocol.HostMessage{Ack: &struct{}{}}
	})
	if err := store.SetCredentials(server.URL, "credential", "host"); err != nil {
		t.Fatal(err)
	}
	host := newTestHost(store, server.Client())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- host.serveRemote(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("host shutdown hung")
		}
	}()
	select {
	case <-synced:
	case <-time.After(5 * time.Second):
		t.Fatal("initial sync missing")
	}
	waitForTestPID(t, gate+".started")
	host.controlClient().Close()
	select {
	case <-synced:
	case <-time.After(5 * time.Second):
		t.Fatal("host did not reconnect")
	}
	if attempts := host.managementAttempts(); len(attempts) != 1 || attempts[0].AttemptToken != "attempt" {
		t.Fatalf("reconnect lost admitted management: %+v", attempts)
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-completed:
		if result.Status != "success" || result.AttemptToken != "attempt" {
			t.Fatalf("session disconnect canceled shell: %+v", result)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shell did not complete across reconnect")
	}
}

func TestManagementCancellationFencesExactAttemptAndStopsShell(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(t.TempDir(), "cancel-shell")
	input, err := json.Marshal(protocol.ShellInput{Command: executable, Environment: map[string]string{"AIRLOCK_CONNECTOR_HOST_TEST_SHELL_GATE": gate}})
	if err != nil {
		t.Fatal(err)
	}
	completed := make(chan protocol.HostManagementCompletion, 2)
	server := controlTestServer(t, func(m protocol.HostMessage) protocol.HostMessage {
		if m.ManagementCompletion != nil {
			completed <- *m.ManagementCompletion
		}
		return protocol.HostMessage{Ack: &struct{}{}}
	})
	if err := store.SetCredentials(server.URL, "credential", "host"); err != nil {
		t.Fatal(err)
	}
	host := newTestHost(store, server.Client())
	host.client = connectTestClient(t, server)
	defer host.controlClient().Close()
	work := protocol.HostWork{Kind: protocol.HostWorkShell, ManagementJob: &protocol.HostManagementJob{JobID: "cancel-job", AttemptToken: "cancel-attempt", Input: input, Deadline: time.Now().Add(30 * time.Second)}}
	host.handleWork(t.Context(), work)
	waitForTestPID(t, gate+".started")
	host.handleWork(t.Context(), protocol.HostWork{Kind: protocol.HostWorkManagementCancel, Cancel: &protocol.ChildCancel{JobID: "foreign-job", AttemptToken: "cancel-attempt"}})
	select {
	case result := <-completed:
		t.Fatalf("foreign job cancelled execution: %+v", result)
	case <-time.After(30 * time.Millisecond):
	}
	host.handleWork(t.Context(), protocol.HostWork{Kind: protocol.HostWorkManagementCancel, Cancel: &protocol.ChildCancel{JobID: "cancel-job", AttemptToken: "foreign-attempt"}})
	select {
	case result := <-completed:
		t.Fatalf("foreign attempt cancelled execution: %+v", result)
	case <-time.After(30 * time.Millisecond):
	}
	host.handleWork(t.Context(), protocol.HostWork{Kind: protocol.HostWorkManagementCancel, Cancel: &protocol.ChildCancel{JobID: "cancel-job", AttemptToken: "cancel-attempt"}})
	select {
	case result := <-completed:
		if result.Status != "canceled" {
			t.Fatalf("cancellation outcome %+v", result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("management cancellation did not terminate shell")
	}
}

func TestManagementShellInvokesLocalLifecycle(t *testing.T) {
	for _, operation := range []string{"status", "update", "rollback"} {
		for _, cancelShell := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cancel=%t", operation, cancelShell), func(t *testing.T) {
				t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
				store, err := OpenStore(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				host := newTestHost(store, nil)
				defer host.Close(context.Background())
				executable, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := host.InstallLocal(t.Context(), LocalArtifactInput{InstallationID: inventoryID, SourcePath: executable, Settings: json.RawMessage(`{"slot":"initial"}`)}, false); err != nil {
					t.Fatal(err)
				}
				if operation == "rollback" {
					if _, err := host.InstallLocal(t.Context(), LocalArtifactInput{InstallationID: inventoryID, SourcePath: executable, Settings: json.RawMessage(`{"slot":"second"}`)}, true); err != nil {
						t.Fatal(err)
					}
				}
				control, err := NewLocalControlServer(host, 0)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				controlDone := make(chan error, 1)
				go func() { controlDone <- control.Serve(ctx) }()
				defer func() {
					cancel()
					if err := <-controlDone; err != nil {
						t.Error(err)
					}
				}()
				completions := make(chan protocol.HostManagementCompletion, 10)
				server := controlTestServer(t, func(message protocol.HostMessage) protocol.HostMessage {
					if message.ManagementCompletion != nil {
						completions <- *message.ManagementCompletion
					}
					return protocol.HostMessage{Ack: &struct{}{}}
				})
				host.client = connectTestClient(t, server)
				defer host.client.Close()
				gate := filepath.Join(t.TempDir(), "nested-shell")
				input, err := json.Marshal(protocol.ShellInput{Command: executable, Arguments: []string{"__airlock_test_control", store.Root(), inventoryID, operation, executable, gate}})
				if err != nil {
					t.Fatal(err)
				}
				job := protocol.HostManagementJob{JobID: "nested-shell", AttemptToken: "nested-attempt", Input: input, Deadline: time.Now().Add(25 * time.Second)}
				host.handleWork(ctx, protocol.HostWork{Kind: protocol.HostWorkShell, ManagementJob: &job})
				defer cancelManagementTestAttempt(host, job)
				waitForManagementControl(t, gate+".started", completions)
				// Recovery runs while the nested operation has completed and its
				// shell still owns the admitted remote management attempt.
				host.recoverManagementOutcomes(t.Context())
				journal, found, err := store.loadManagementOutcome(job.JobID)
				if err != nil || !found || journal.Status != "running" || journal.ProcessID == 0 {
					t.Fatalf("live shell journal was recovered: %+v, %t, %v", journal, found, err)
				}
				if attempts := host.managementAttempts(); len(attempts) != 1 || attempts[0].JobID != job.JobID || attempts[0].AttemptToken != job.AttemptToken {
					t.Fatalf("nested operation changed shell ownership: %+v", attempts)
				}
				stale := managementOutcome{JobID: "interrupted-shell", AttemptToken: "interrupted-attempt", Kind: protocol.HostWorkShell, Status: "running"}
				if err := store.saveManagementOutcome(stale); err != nil {
					t.Fatal(err)
				}
				host.recoverManagementOutcomes(t.Context())
				recovered, found, err := store.loadManagementOutcome(stale.JobID)
				if err != nil || !found || recovered.Status != "error" {
					t.Fatalf("live shell suppressed unrelated interrupted recovery: %+v, %t, %v", recovered, found, err)
				}
				competing := protocol.HostManagementJob{JobID: "competing-remove", AttemptToken: "competing-attempt", Deadline: time.Now().Add(5 * time.Second)}
				host.handleManagement(t.Context(), protocol.HostWorkConnectorRemove, inventoryID, competing)
				select {
				case result := <-completions:
					if result.JobID != competing.JobID || result.Status != "error" || !strings.Contains(result.Error, "another management shell attempt") {
						t.Fatalf("competing remote operation was admitted: %+v", result)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("competing remote attempt blocked behind the shell")
				}
				if _, found, err := store.loadManagementOutcome(competing.JobID); err != nil || found {
					t.Fatalf("competing remote attempt wrote an execution journal: %t, %v", found, err)
				}
				selected, exists := store.Connector(inventoryID)
				if !exists {
					t.Fatal("nested operation removed installation")
				}
				wantSettings := `{"slot":"initial"}`
				if operation == "update" {
					wantSettings = `{"slot":"updated"}`
				}
				if string(selected.Settings) != wantSettings {
					t.Fatalf("nested operation selected settings %s, want %s", selected.Settings, wantSettings)
				}
				if cancelShell {
					cancelManagementTestAttempt(host, job)
				} else if err := os.WriteFile(gate, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				select {
				case result := <-completions:
					want := "success"
					if cancelShell {
						want = "canceled"
					}
					if result.JobID != job.JobID || result.AttemptToken != job.AttemptToken || result.Status != want {
						t.Fatalf("nested shell result = %+v, want %s", result, want)
					}
					if !cancelShell {
						var output protocol.ShellOutput
						if err := json.Unmarshal(result.Output, &output); err != nil || output.ExitCode != 0 {
							t.Fatalf("nested lifecycle failed: %+v, %v", output, err)
						}
					}
				case <-time.After(5 * time.Second):
					t.Fatal("nested shell did not settle")
				}
			})
		}
	}
}

func cancelManagementTestAttempt(host *Host, job protocol.HostManagementJob) {
	host.handleWork(context.Background(), protocol.HostWork{Kind: protocol.HostWorkManagementCancel, Cancel: &protocol.ChildCancel{JobID: job.JobID, AttemptToken: job.AttemptToken}})
}

func TestManagementShellCancellationDuringLocalUpdate(t *testing.T) {
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := newTestHost(store, nil)
	defer host.Close(context.Background())
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	before, err := host.InstallLocal(t.Context(), LocalArtifactInput{InstallationID: inventoryID, SourcePath: executable, Settings: json.RawMessage(`{"slot":"initial"}`)}, false)
	if err != nil {
		t.Fatal(err)
	}
	control, err := NewLocalControlServer(host, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	controlDone := make(chan error, 1)
	go func() { controlDone <- control.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-controlDone; err != nil {
			t.Error(err)
		}
	}()
	completions := make(chan protocol.HostManagementCompletion, 10)
	server := controlTestServer(t, func(message protocol.HostMessage) protocol.HostMessage {
		if message.ManagementCompletion != nil {
			completions <- *message.ManagementCompletion
		}
		return protocol.HostMessage{Ack: &struct{}{}}
	})
	host.client = connectTestClient(t, server)
	defer host.client.Close()
	manifestPIDPath := filepath.Join(t.TempDir(), "manifest-pid")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_HANG", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_MANIFEST_STARTED_PATH", manifestPIDPath)
	input, err := json.Marshal(protocol.ShellInput{Command: executable, Arguments: []string{"__airlock_test_control", store.Root(), inventoryID, "update", executable, filepath.Join(t.TempDir(), "never-released")}})
	if err != nil {
		t.Fatal(err)
	}
	job := protocol.HostManagementJob{JobID: "inflight-shell", AttemptToken: "inflight-attempt", Input: input, Deadline: time.Now().Add(25 * time.Second)}
	host.handleWork(ctx, protocol.HostWork{Kind: protocol.HostWorkShell, ManagementJob: &job})
	defer cancelManagementTestAttempt(host, job)
	waitForManagementControl(t, manifestPIDPath, completions)
	manifestPID := waitForTestPID(t, manifestPIDPath)
	cancelManagementTestAttempt(host, job)
	select {
	case result := <-completions:
		if result.JobID != job.JobID || result.AttemptToken != job.AttemptToken || result.Status != "canceled" {
			t.Fatalf("in-flight nested update cancellation = %+v", result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not release nested lifecycle serialization")
	}
	waitForStoppedTestProcess(t, manifestPID)
	selected, exists := store.Connector(inventoryID)
	if !exists || selected.ActiveDigest != before.ActiveDigest || !settingsEqual(selected.Settings, before.Settings) {
		t.Fatalf("canceled staging changed selected installation: %+v", selected)
	}
	client, err := NewLocalControlClient(store.Root())
	if err != nil {
		t.Fatal(err)
	}
	statusCtx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if _, err := client.Statuses(statusCtx, inventoryID); err != nil {
		t.Fatal("local lifecycle lock was not released", err)
	}
}

func waitForManagementControl(t *testing.T, path string, completions <-chan protocol.HostManagementCompletion) {
	t.Helper()
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case result := <-completions:
			var output protocol.ShellOutput
			_ = json.Unmarshal(result.Output, &output)
			t.Fatalf("shell completed before nested control operation: %+v, stderr=%s", result, output.Stderr)
		case <-deadline.C:
			t.Fatal("nested control operation did not complete")
		case <-tick.C:
		}
	}
}

func TestRemoteRemovalConfirmsAbsentInstallation(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := NewHost(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := host.remove(t.Context(), inventoryID, false); err != nil {
		t.Fatalf("remote removal of failed install: %v", err)
	}
	if err := host.Remove(t.Context(), inventoryID); err == nil {
		t.Fatal("local removal of unknown installation succeeded")
	}
}

func TestRemoteManagementAbsentRemovalPolicy(t *testing.T) {
	for _, mode := range []AccessMode{AccessFull, AccessManage, AccessUpdates, AccessNone} {
		t.Run(string(mode), func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if err := store.SetAccessMode(mode); err != nil {
				t.Fatal(err)
			}
			completed := make(chan protocol.HostManagementCompletion, 1)
			server := controlTestServer(t, func(message protocol.HostMessage) protocol.HostMessage {
				if message.ManagementCompletion != nil {
					completed <- *message.ManagementCompletion
				}
				return protocol.HostMessage{Ack: &struct{}{}}
			})
			host := newTestHost(store, server.Client())
			host.client = connectTestClient(t, server)
			host.handleManagement(t.Context(), protocol.HostWorkConnectorRemove, inventoryID, protocol.HostManagementJob{
				JobID: "remove", AttemptToken: "attempt", Deadline: time.Now().Add(5 * time.Second),
			})
			select {
			case completion := <-completed:
				if mode == AccessFull || mode == AccessManage {
					if completion.Status != "success" || completion.Error != "" {
						t.Fatalf("absent removal failed: %+v", completion)
					}
				} else if completion.Status != "error" || !strings.Contains(completion.Error, "local access policy denied") {
					t.Fatalf("absent removal not denied: %+v", completion)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("missing management completion")
			}
		})
	}
}

func TestAccessModeChangeIsLoggedAndWakesRemoteSync(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var output bytes.Buffer
	host := NewHost(store, nil, slog.New(slog.NewJSONHandler(&output, nil)))
	if err := host.SetAccessMode(AccessNone); err != nil {
		t.Fatal(err)
	}
	if store.AccessMode() != AccessNone {
		t.Fatalf("access mode = %q", store.AccessMode())
	}
	select {
	case <-host.stateChanged:
	default:
		t.Fatal("access mode change did not wake remote synchronization")
	}
	if log := output.String(); !strings.Contains(log, `"msg":"access mode changed"`) || !strings.Contains(log, `"current":"none"`) {
		t.Fatalf("log = %s", log)
	}
}

func TestRollbackSlotsSwappedIncludesSettingsForSameArtifact(t *testing.T) {
	activeManifest := protocol.Manifest{ArtifactDigest: "same", InterfaceHash: "active"}
	previousManifest := protocol.Manifest{ArtifactDigest: "same", InterfaceHash: "previous"}
	before := ConnectorRecord{
		ActiveDigest: "same", PreviousDigest: "same", Filename: "connector", PreviousFilename: "connector",
		Settings: json.RawMessage(`{"slot":"active"}`), PreviousSettings: json.RawMessage(`{"slot":"previous"}`),
		StorageOrigins: []string{"https://active.example"}, PreviousStorageOrigins: []string{"https://previous.example"},
		Manifest: activeManifest, PreviousManifest: &previousManifest,
	}
	if rollbackSlotsSwapped(before, before) {
		t.Fatal("unchanged same-digest slots were treated as a completed rollback")
	}
	current := ConnectorRecord{
		ActiveDigest: before.PreviousDigest, PreviousDigest: before.ActiveDigest,
		Filename: before.PreviousFilename, PreviousFilename: before.Filename,
		Settings: before.PreviousSettings, PreviousSettings: before.Settings,
		StorageOrigins: before.PreviousStorageOrigins, PreviousStorageOrigins: before.StorageOrigins,
		Manifest: previousManifest, PreviousManifest: &activeManifest,
	}
	if !rollbackSlotsSwapped(current, before) {
		t.Fatal("fully swapped same-digest slots were not recognized")
	}
}
