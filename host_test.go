package connectorhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

func TestRemoteInstallInspectionPersistenceFailStops(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("isolated shell filesystem fault injection")
	}
	for _, stage := range []string{"intent", "failure"} {
		t.Run(stage, func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			state := filepath.Join(store.Root(), "host.json")
			body := []byte("#!/bin/sh\nexit 1\n")
			if stage == "failure" {
				body = []byte(fmt.Sprintf("#!/bin/sh\nset -e\nmv %q %q\nmkdir %q\nexit 1\n", state, state+".retained", state))
			} else {
				if err := os.Rename(state, state+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(state, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
			defer server.Close()
			host := newTestHost(store, server.Client())
			digest := sha256.Sum256(body)
			manifest := helperManifest()
			manifest.ArtifactDigest = hex.EncodeToString(digest[:])
			input := protocol.ConnectorArtifactInput{InstallationID: inventoryID, URL: server.URL, Filename: "candidate.sh", SHA256: manifest.ArtifactDigest, SizeBytes: int64(len(body)), ExpectedManifest: &manifest}
			if err := host.installRemote(t.Context(), input, false, &protocol.ActiveAttempt{JobID: inventoryID, AttemptToken: otherInventoryID}); !errors.Is(err, ErrActivationPersistence) {
				t.Fatalf("remote inspection persistence fault = %v", err)
			}
			select {
			case fatal := <-host.outputFailure:
				if !errors.Is(fatal, ErrActivationPersistence) {
					t.Fatal(fatal)
				}
			default:
				t.Fatal("remote install did not request daemon fail-stop")
			}
			paths, err := filepath.Glob(filepath.Join(store.Root(), "connectors", inventoryID, "staging", ".artifact-*"))
			if err != nil || len(paths) != 1 {
				t.Fatalf("persistence uncertainty discarded staging: %v, %v", paths, err)
			}
			if len(store.Connectors()) != 0 || len(store.PendingInventoryMutations()) != 0 {
				t.Fatal("inspection persistence fault fabricated selection or settlement")
			}
		})
	}
}

func TestSyncAdvertisesManagementProtocol(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := newTestHost(store, nil)
	request := host.syncRequest()
	if request.Host.ProtocolVersion != 3 {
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
			if m.Sync.Host.ProtocolVersion != 3 {
				t.Errorf("WSS synchronization version = %d, want management V3", m.Sync.Host.ProtocolVersion)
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

func TestManagementShellReplacementPreservesOwnerJournal(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(t.TempDir(), "owner-shell")
	input, err := json.Marshal(protocol.ShellInput{Command: executable, Environment: map[string]string{"AIRLOCK_CONNECTOR_HOST_TEST_SHELL_GATE": gate}})
	if err != nil {
		t.Fatal(err)
	}
	owner := protocol.HostManagementJob{JobID: "shared-shell-job", AttemptToken: "owner-attempt", Input: input, Deadline: time.Now().Add(30 * time.Second)}
	replacement := owner
	replacement.AttemptToken = "replacement-attempt"
	rejections := make(chan protocol.HostManagementCompletion, 1)
	var acknowledgeOwner atomic.Bool
	var resultsMu sync.Mutex
	var ownerResults []protocol.HostManagementCompletion
	server := controlTestServer(t, func(message protocol.HostMessage) protocol.HostMessage {
		if result := message.ManagementCompletion; result != nil {
			if result.AttemptToken == replacement.AttemptToken {
				rejections <- *result
			} else if result.AttemptToken == owner.AttemptToken {
				resultsMu.Lock()
				ownerResults = append(ownerResults, *result)
				resultsMu.Unlock()
				if !acknowledgeOwner.Load() {
					return protocol.HostMessage{Error: &protocol.HostMessageError{Code: 503, Message: "owner acknowledgment unavailable"}}
				}
			}
		}
		return protocol.HostMessage{Ack: &struct{}{}}
	})
	host := newTestHost(store, server.Client())
	host.client = connectTestClient(t, server)
	host.handleWork(t.Context(), protocol.HostWork{Kind: protocol.HostWorkShell, ManagementJob: &owner})
	defer func() {
		cancelManagementTestAttempt(host, owner)
		waitForManagementAttemptGone(t, host, owner)
	}()
	pid := waitForTestPID(t, gate+".started")
	before, err := os.ReadFile(store.managementOutcomePath(owner.JobID))
	if err != nil {
		t.Fatal(err)
	}
	liveJournal, found, err := store.loadManagementOutcome(owner.JobID)
	if err != nil || !found || liveJournal.ProcessID == 0 {
		t.Fatalf("owner did not persist its shell-helper PID: %+v, %t, %v", liveJournal, found, err)
	}
	assertOwner := func() {
		t.Helper()
		body, err := os.ReadFile(store.managementOutcomePath(owner.JobID))
		if err != nil || !bytes.Equal(body, before) {
			t.Fatalf("replacement changed or deleted the live owner's journal: %s, %v", body, err)
		}
		journal, found, err := store.loadManagementOutcome(owner.JobID)
		if err != nil || !found || journal.AttemptToken != owner.AttemptToken || journal.Status != "running" || journal.ProcessID != liveJournal.ProcessID {
			t.Fatalf("owner interrupted-execution evidence lost: %+v, %t, %v", journal, found, err)
		}
		if attempts := host.managementAttempts(); len(attempts) != 1 || attempts[0].JobID != owner.JobID || attempts[0].AttemptToken != owner.AttemptToken {
			t.Fatalf("replacement changed exact live ownership: %+v", attempts)
		}
	}
	host.handleWork(t.Context(), protocol.HostWork{Kind: protocol.HostWorkShell, ManagementJob: &replacement})
	select {
	case rejected := <-rejections:
		if rejected.JobID != owner.JobID || rejected.AttemptToken != replacement.AttemptToken || rejected.Status != "error" || !strings.Contains(rejected.Error, "another management shell attempt") {
			t.Fatalf("replacement rejection = %+v", rejected)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement was not rejected")
	}
	// Active ownership is released only after the acknowledged completion's
	// deferred journal cleanup, so this is a cleanup barrier, not a timing guess.
	waitForManagementAttemptGone(t, host, replacement)
	assertOwner()
	stale := managementOutcome{JobID: "interrupted-other-shell", AttemptToken: "stale-attempt", Kind: protocol.HostWorkShell, Status: "running"}
	if err := store.saveManagementOutcome(stale); err != nil {
		t.Fatal(err)
	}
	host.recoverManagementOutcomes(t.Context())
	assertOwner()
	recovered, found, err := store.loadManagementOutcome(stale.JobID)
	if err != nil || !found || recovered.Status != "error" {
		t.Fatalf("unrelated recovery was suppressed: %+v, %t, %v", recovered, found, err)
	}
	cancelManagementTestAttempt(host, replacement)
	assertOwner()
	cancelManagementTestAttempt(host, owner)
	waitForManagementAttemptGone(t, host, owner)
	waitForStoppedTestProcess(t, pid)
	waitForStoppedTestProcess(t, liveJournal.ProcessID)
	terminal, found, err := store.loadManagementOutcome(owner.JobID)
	if err != nil || !found || terminal.AttemptToken != owner.AttemptToken || terminal.Status != "canceled" || terminal.ProcessID != 0 {
		t.Fatalf("owner terminal settlement lost: %+v, %t, %v", terminal, found, err)
	}
	want := protocol.HostManagementCompletion{JobID: terminal.JobID, AttemptToken: terminal.AttemptToken, Status: terminal.Status, Output: terminal.Output, Error: terminal.Error, InventoryRevision: terminal.InventoryRevision}
	resultsMu.Lock()
	for _, result := range ownerResults {
		if !reflect.DeepEqual(result, want) {
			t.Errorf("owner terminal result changed: %+v, want %+v", result, want)
		}
	}
	resultCount := len(ownerResults)
	resultsMu.Unlock()
	if resultCount == 0 {
		t.Fatal("owner terminal result was not delivered")
	}
	// A fresh Host has no in-memory execution identity and must replay the
	// durable terminal result without rerunning the shell or replacing its token.
	restarted := newTestHost(store, server.Client())
	restarted.client = connectTestClient(t, server)
	restarted.recoverManagementOutcomes(t.Context())
	acknowledgeOwner.Store(true)
	restarted.flushManagementOutcomes(t.Context())
	resultsMu.Lock()
	if len(ownerResults) != resultCount+1 || !reflect.DeepEqual(ownerResults[len(ownerResults)-1], want) {
		t.Errorf("restart did not replay the exact owner result: %+v", ownerResults)
	}
	resultsMu.Unlock()
	if _, found, err := store.loadManagementOutcome(owner.JobID); err != nil || found {
		t.Fatalf("acknowledged owner result was not removed: %t, %v", found, err)
	}
}

func waitForManagementAttemptGone(t *testing.T, host *Host, job protocol.HostManagementJob) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		found := false
		for _, attempt := range host.managementAttempts() {
			found = found || attempt.JobID == job.JobID && attempt.AttemptToken == job.AttemptToken
		}
		if !found {
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("management attempt did not settle")
		case <-tick.C:
		}
	}
}

func TestFlushManagementOutcomesPreservesChangedJournalDuringAcknowledgment(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*managementOutcome)
	}{
		{name: "new running attempt", change: func(outcome *managementOutcome) {
			outcome.AttemptToken, outcome.Status, outcome.ProcessID = "replacement", "running", 42
		}},
		{name: "new terminal attempt", change: func(outcome *managementOutcome) { outcome.AttemptToken = "replacement" }},
		{name: "same attempt changed result", change: func(outcome *managementOutcome) { outcome.Output = json.RawMessage(`{"exitCode":1}`) }},
		{name: "same attempt running", change: func(outcome *managementOutcome) { outcome.Status, outcome.ProcessID = "running", 42 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			outcome := managementOutcome{JobID: "flush-job", AttemptToken: "flushed-attempt", Kind: protocol.HostWorkShell, Status: "success", Output: json.RawMessage(`{"exitCode":0}`)}
			if err := store.saveManagementOutcome(outcome); err != nil {
				t.Fatal(err)
			}
			var written []byte
			var writeErr error
			writeDone := make(chan struct{})
			var delivered atomic.Int64
			server := controlTestServer(t, func(message protocol.HostMessage) protocol.HostMessage {
				if result := message.ManagementCompletion; result != nil {
					delivered.Add(1)
					if result.JobID != outcome.JobID || result.AttemptToken != outcome.AttemptToken || result.Status != outcome.Status || !settingsEqual(result.Output, outcome.Output) {
						t.Errorf("unexpected flushed result: %+v", result)
					}
					next := outcome
					test.change(&next)
					writeErr = store.saveManagementOutcome(next)
					if writeErr == nil {
						written, writeErr = os.ReadFile(store.managementOutcomePath(next.JobID))
					}
					close(writeDone)
				}
				return protocol.HostMessage{Ack: &struct{}{}}
			})
			host := newTestHost(store, server.Client())
			host.client = connectTestClient(t, server)
			host.flushManagementOutcomes(t.Context())
			select {
			case <-writeDone:
			case <-time.After(5 * time.Second):
				t.Fatal("flush did not reach acknowledgment barrier")
			}
			if writeErr != nil || delivered.Load() != 1 {
				t.Fatalf("flush acknowledgment barrier failed: delivered=%d, error=%v", delivered.Load(), writeErr)
			}
			body, err := os.ReadFile(store.managementOutcomePath(outcome.JobID))
			if err != nil || !bytes.Equal(written, body) {
				t.Fatalf("stale flush acknowledgment removed/changed the current journal: %s, %v", body, err)
			}
		})
	}
}

func TestManagementStartedEventFailureRetainsTerminalOutcome(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var acknowledge atomic.Bool
	var completions atomic.Int64
	server := controlTestServer(t, func(message protocol.HostMessage) protocol.HostMessage {
		if message.ManagementEvent != nil {
			return protocol.HostMessage{Error: &protocol.HostMessageError{Code: 503, Message: "started event unavailable"}}
		}
		if message.ManagementCompletion != nil {
			completions.Add(1)
			if !acknowledge.Load() {
				return protocol.HostMessage{Error: &protocol.HostMessageError{Code: 503, Message: "completion unavailable"}}
			}
		}
		return protocol.HostMessage{Ack: &struct{}{}}
	})
	host := newTestHost(store, server.Client())
	host.client = connectTestClient(t, server)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(t.TempDir(), "must-not-execute")
	input, err := json.Marshal(protocol.ShellInput{Command: executable, Environment: map[string]string{"AIRLOCK_CONNECTOR_HOST_TEST_SHELL_GATE": gate}})
	if err != nil {
		t.Fatal(err)
	}
	job := protocol.HostManagementJob{JobID: "failed-started-event", AttemptToken: "attempt", Input: input, Deadline: time.Now().Add(30 * time.Second)}
	host.handleManagement(t.Context(), protocol.HostWorkShell, "", job)
	terminal, found, err := store.loadManagementOutcome(job.JobID)
	if err != nil || !found || terminal.AttemptToken != job.AttemptToken || terminal.Status != "error" || terminal.ProcessID != 0 || !strings.Contains(terminal.Error, "started event unavailable") {
		t.Fatalf("started-event failure lost its terminal journal: %+v, %t, %v", terminal, found, err)
	}
	if completions.Load() == 0 {
		t.Fatal("terminal completion was not attempted")
	}
	if _, err := os.Stat(gate + ".started"); !os.IsNotExist(err) {
		t.Fatalf("shell executed despite started-event failure: %v", err)
	}
	host.recoverManagementOutcomes(t.Context())
	recovered, found, err := store.loadManagementOutcome(job.JobID)
	if err != nil || !found || !reflect.DeepEqual(recovered, terminal) {
		t.Fatalf("terminal journal changed during recovery: %+v, %t, %v", recovered, found, err)
	}
	acknowledge.Store(true)
	host.flushManagementOutcomes(t.Context())
	if _, found, err := store.loadManagementOutcome(job.JobID); err != nil || found {
		t.Fatalf("acknowledged terminal error was not removed: %t, %v", found, err)
	}
}

func TestManagementShellInvokesLocalLifecycle(t *testing.T) {
	for _, operation := range []string{"status", "update", "rollback", "start"} {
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
				argument := executable
				if operation == "start" {
					selected, _ := store.Connector(inventoryID)
					argument = selected.ActiveDigest
				}
				input, err := json.Marshal(protocol.ShellInput{Command: executable, Arguments: []string{"__airlock_test_control", store.Root(), inventoryID, operation, argument, gate}})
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
