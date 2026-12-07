package connectorhost

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
	"github.com/google/uuid"
)

type failedActivationInput struct{}

func (failedActivationInput) Write([]byte) (int, error) {
	return 0, errors.New("injected stop write failure")
}
func (failedActivationInput) Close() error { return nil }

func TestSupervisorActivationPersistsActualFailureStage(t *testing.T) {
	for _, stage := range []string{"stopping", "launching", "readiness", "cleanup"} {
		t.Run(stage, func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			record := stageSupervisorTestConnector(t, store, inventoryID, json.RawMessage(`{}`))
			supervisor := NewSupervisor(store, nil)
			defer supervisor.Close(context.Background())
			t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
			if stage == "stopping" || stage == "cleanup" {
				child := &childProcess{input: failedActivationInput{}, encoder: protocol.NewChildEncoder(failedActivationInput{}), processDone: make(chan error), outputDone: make(chan struct{}), active: map[string]protocol.JobRequest{"attempt": {JobID: uuid.NewString(), AttemptToken: uuid.NewString()}}}
				var stopped sync.Once
				child.terminate = func() error {
					stopped.Do(func() { close(child.processDone); close(child.outputDone) })
					if stage == "cleanup" {
						return ErrProcessCleanupUncertain
					}
					return nil
				}
				supervisor.children[inventoryID] = child
			}
			if stage == "launching" {
				if err := os.WriteFile(filepath.Join(store.Root(), "logs"), []byte("block log directory"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "readiness" {
				t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_READINESS", "fail")
			}
			record = store.newActivation(record, "install", &protocol.ActiveAttempt{JobID: uuid.NewString(), AttemptToken: uuid.NewString()})
			if err := supervisor.Activate(t.Context(), record); err == nil {
				t.Fatal("injected activation fault succeeded")
			}
			saved, _ := store.Connector(inventoryID)
			if !held(saved) || saved.Activation.Observation.Stage != stage || saved.Activation.Receipt == nil || saved.Activation.Receipt.Status != "error" {
				t.Fatalf("incorrect persisted failure stage/receipt: %+v", saved.Activation)
			}
			mutations := store.PendingInventoryMutations()
			if len(mutations) != 1 || mutations[0].Activation == nil || mutations[0].Activation.Stage != stage {
				t.Fatalf("incorrect public stage: %+v", mutations)
			}
		})
	}
}

func TestActivationCommitPersistenceFaultFailStopsWithoutTerminalReceipt(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := stageSupervisorTestConnector(t, store, inventoryID, json.RawMessage(`{}`))
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_BLOCK_COMMIT_STATE", filepath.Join(store.Root(), "host.json"))
	host := newTestHost(store, nil)
	defer host.Close(context.Background())
	if err := host.activate(t.Context(), record, "install", nil); !errors.Is(err, ErrActivationPersistence) {
		t.Fatalf("commit persistence fault = %v", err)
	}
	select {
	case err := <-host.outputFailure:
		if !errors.Is(err, ErrActivationPersistence) {
			t.Fatal(err)
		}
	default:
		t.Fatal("commit persistence fault did not request daemon fail-stop")
	}
	saved, _ := store.Connector(inventoryID)
	if !held(saved) || saved.Activation.Observation.Stage != "readiness" || saved.Activation.Observation.Phase != "activating" || saved.Activation.Receipt != nil || len(store.PendingInventoryMutations()) != 0 {
		t.Fatalf("persistence fault overwrote the last durable intent: %+v", saved.Activation)
	}
	if err := store.verifyInspectionCleanup(inventoryID, true); err != nil {
		t.Fatal(err)
	}
	execution := store.state.Executions[executionKey(inventoryID, "runtime")]
	if err := store.verifyExecutionCleanup(execution, true); err != nil {
		t.Fatalf("uncommitted child lacks a completed cleanup attempt: %v", err)
	}
	wantProofErr := error(nil)
	if guardCleanupMethod() == "best-effort" {
		wantProofErr = ErrProcessCleanupUncertain
	}
	if err := store.verifyExecutionStopped(execution); !errors.Is(err, wantProofErr) {
		t.Fatalf("uncommitted child cleanup proof = %v, want %v", err, wantProofErr)
	}
}

func TestSupervisorChildProtocolIsIndependentOfManagement(t *testing.T) {
	for _, test := range []struct {
		name         string
		childVersion string
		valid        bool
	}{
		{name: "child-v2", childVersion: "2", valid: true},
		{name: "unsupported-child", childVersion: "1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			record := stageSupervisorTestConnector(t, store, uuid.NewString(), json.RawMessage(`{}`))
			if err := store.PutConnector(record); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
			t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD_VERSION", test.childVersion)
			supervisor := NewSupervisor(store, nil)
			defer supervisor.Close(context.Background())
			err = supervisor.Activate(t.Context(), store.newActivation(record, "install", nil))
			if (err == nil) != test.valid {
				t.Fatalf("child handshake %s: %v", test.childVersion, err)
			}
			if !test.valid && !strings.Contains(err.Error(), "invalid readiness handshake") {
				t.Fatalf("wrong failure for child handshake %s: %v", test.childVersion, err)
			}
		})
	}
}

func TestDispatchRejectsIncompatibleRequestContract(t *testing.T) {
	for _, version := range []int{0, 1, protocol.RequestContractVersion + 1} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			supervisor := NewSupervisor(nil, nil)
			defer supervisor.Close(context.Background())
			err := supervisor.Dispatch("installation", protocol.JobRequest{RequestContractVersion: version})
			if err == nil || !strings.Contains(err.Error(), "incompatible connector request lifetime contract") {
				t.Fatalf("Dispatch() = %v", err)
			}
			if supervisor.ActiveCount() != 0 {
				t.Fatal("incompatible delivery consumed capacity")
			}
		})
	}
}

func TestPreservedV1StateDoesNotPreventHostStartup(t *testing.T) {
	for _, activeV1 := range []bool{true, false} {
		name := "v2 active with v1 rollback"
		if activeV1 {
			name = "v1 active"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			store, err := OpenStore(root)
			if err != nil {
				t.Fatal(err)
			}
			record := stageSupervisorTestConnector(t, store, uuid.NewString(), json.RawMessage(`{}`))
			t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
			installed := NewSupervisor(store, nil)
			if err := installed.Activate(t.Context(), store.newActivation(record, "install", nil)); err != nil {
				t.Fatal(err)
			}
			if err := installed.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			record, _ = store.Connector(record.InstallationID)
			record.Activation = nil
			v1 := record.Manifest
			v1.ProtocolMajor = 1
			v1.Features = []string{"hosted-child-v1"}
			if activeV1 {
				record.Manifest = v1
			} else {
				v1.ArtifactDigest = record.ActiveDigest
				record.PreviousDigest = v1.ArtifactDigest
				record.PreviousFilename = record.Filename
				record.PreviousManifest = &v1
				record.PreviousSettings = json.RawMessage(`{}`)
			}
			if err := store.PutLocalConnector(record); err != nil {
				t.Fatal(err)
			}
			journalDir := filepath.Join(store.ChildStateDirectory(record.InstallationID), "jobs")
			if err := os.MkdirAll(journalDir, 0o700); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(journalDir, "indeterminate.json")
			body := []byte(`{"version":1,"status":"indeterminate"}`)
			if err := os.WriteFile(journal, body, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = OpenStore(root)
			if err != nil {
				t.Fatal("preserved state prevented local management", err)
			}
			defer store.Close()
			retained, ok := store.Connector(record.InstallationID)
			if !ok {
				t.Fatal("installation was discarded")
			}
			if activeV1 && retained.Manifest.ProtocolMajor != 1 || !activeV1 && (retained.PreviousManifest == nil || retained.PreviousManifest.ProtocolMajor != 1) {
				t.Fatal("V1 metadata was relabeled or lost")
			}
			mutations := store.PendingInventoryMutations()
			if len(mutations) != 1 {
				t.Fatalf("pending inventory lost: %+v", mutations)
			}
			if err := protocol.ValidateHostConnectorInventoryMutationRequest(mutations[0]); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
			supervisor := NewSupervisor(store, nil)
			defer supervisor.Close(context.Background())
			if err := supervisor.StartAll(t.Context()); err != nil {
				t.Fatal("incompatible installation prevented host startup", err)
			}
			statuses := supervisor.Statuses()
			if len(statuses) != 1 {
				t.Fatalf("statuses = %+v", statuses)
			}
			if activeV1 {
				wantReadiness := protocol.ReadinessIncompatible
				wantStartErr := ErrIncompatibleChild
				if guardCleanupMethod() == "best-effort" {
					wantReadiness, wantStartErr = protocol.ReadinessUnhealthy, ErrRecoveryRequired
					selected, _ := store.Connector(record.InstallationID)
					if !held(selected) || !selected.Activation.Observation.BestEffortCleanup {
						t.Fatal("V1 startup lost its unverified native inspection hold")
					}
				}
				if statuses[0].Readiness != wantReadiness || statuses[0].Manifest.ProtocolMajor != 1 {
					t.Fatalf("V1 installation was executable or relabeled: %+v", statuses[0])
				}
				if err := supervisor.Start(t.Context(), record.InstallationID); !errors.Is(err, wantStartErr) {
					t.Fatalf("V1 startup = %v", err)
				}
				selected, _ := store.Connector(record.InstallationID)
				if err := supervisor.Activate(t.Context(), store.newActivation(selected, "start", nil)); !errors.Is(err, ErrIncompatibleChild) {
					t.Fatalf("intentional V1 activation = %v", err)
				}
			} else if guardCleanupMethod() == "best-effort" {
				selected, _ := store.Connector(record.InstallationID)
				if !held(selected) || statuses[0].Readiness != protocol.ReadinessUnhealthy {
					t.Fatalf("best-effort inspection permitted automatic V2 startup: %+v", statuses[0])
				}
				if err := supervisor.Activate(t.Context(), store.newActivation(selected, "start", nil)); err != nil {
					t.Fatalf("V1 rollback blocked intentional V2 activation: %v", err)
				}
				if supervisor.Statuses()[0].Readiness != protocol.ReadinessReady {
					t.Fatal("intentional V2 activation was not ready")
				}
			} else if statuses[0].Readiness != protocol.ReadinessReady {
				t.Fatalf("V1 rollback blocked V2 activation: %+v", statuses[0])
			}
			if saved, err := os.ReadFile(journal); err != nil || string(saved) != string(body) {
				t.Fatalf("V1 reconciliation journal changed: %s, %v", saved, err)
			}
		})
	}
}

func TestChildInitializationWriteHonorsDeadline(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "instance"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := stageSupervisorTestConnector(t, store, uuid.NewString(), json.RawMessage(`"`+strings.Repeat("x", 900<<10)+`"`))
	if err := store.PutConnector(record); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_NO_STDIN", "1")
	supervisor := NewSupervisor(store, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	started := time.Now()
	_, err = supervisor.launch(ctx, record, true)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("start error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("blocked initialization returned after %s", elapsed)
	}
}

func TestChildCancellationWritesHonorShutdownDeadline(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "instance"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := stageSupervisorTestConnector(t, store, uuid.NewString(), json.RawMessage(`{}`))
	if err := store.PutConnector(record); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_STOP_READING", "1")
	supervisor := NewSupervisor(store, nil)
	if err := supervisor.Activate(t.Context(), store.newActivation(record, "install", nil)); err != nil {
		t.Fatal(err)
	}
	supervisor.mu.RLock()
	child := supervisor.children[record.InstallationID]
	supervisor.mu.RUnlock()
	child.mu.Lock()
	for index := range 20000 {
		token := "attempt-" + strconv.Itoa(index)
		child.active[token] = protocol.JobRequest{JobID: "job-" + strconv.Itoa(index), AttemptToken: token}
	}
	child.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	started := time.Now()
	err = supervisor.Close(ctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("blocked cancellation returned after %s", elapsed)
	}
	supervisor.mu.RLock()
	retained := supervisor.children[record.InstallationID] == child
	supervisor.mu.RUnlock()
	if !retained {
		t.Fatal("failed stop discarded child before exit was confirmed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := supervisor.Stop(context.Background(), record.InstallationID); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stop retry did not confirm process exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestActivateRejectsDuplicateBeforeLaunch(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	first := inventoryTestRecord(inventoryID)
	if err := store.PutConnector(first); err != nil {
		t.Fatal(err)
	}
	supervisor := NewSupervisor(store, nil)
	duplicate := inventoryTestRecord(otherInventoryID)
	err = supervisor.Activate(t.Context(), duplicate)
	if err == nil || !strings.Contains(err.Error(), "duplicate installations") {
		t.Fatalf("admission must precede executable lookup and launch: %v", err)
	}
}

func TestConnectorDescendantsTerminateWithChild(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "instance"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := stageSupervisorTestConnector(t, store, uuid.NewString(), json.RawMessage(`{}`))
	if err := store.PutConnector(record); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(t.TempDir(), "descendant.pid")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_DESCENDANT_PATH", pidPath)
	supervisor := NewSupervisor(store, nil)
	if err := supervisor.Activate(t.Context(), store.newActivation(record, "install", nil)); err != nil {
		t.Fatal(err)
	}
	pid := waitForTestPID(t, pidPath)
	// Allow root and guard race-runtime exit flushes, retaining a bounded
	// shutdown and an independent descendant-liveness assertion.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := supervisor.Close(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for processRunning(pid) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if processRunning(pid) {
		t.Fatalf("connector descendant %d remains running", pid)
	}
}

type drainingSink struct {
	event   chan struct{}
	release chan struct{}
	completionSink
}

func (s *drainingSink) ConnectorEvent(context.Context, string, string, protocol.JobEvent) error {
	close(s.event)
	<-s.release
	return nil
}

func TestParentExitCleansDescendantBeforeDrainingBufferedCompletion(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := stageSupervisorTestConnector(t, store, uuid.NewString(), json.RawMessage(`{}`))
	if err := store.PutConnector(record); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(t.TempDir(), "descendant.pid")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_CHILD", "1")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_DESCENDANT_PATH", pidPath)
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_EXIT_AFTER_JOB", "1")
	completionGate := filepath.Join(t.TempDir(), "complete")
	t.Setenv("AIRLOCK_CONNECTOR_HOST_TEST_COMPLETION_CONTINUE_PATH", completionGate)
	sink := &drainingSink{event: make(chan struct{}), release: make(chan struct{}), completionSink: completionSink{done: make(chan protocol.JobCompletion, 2)}}
	supervisor := NewSupervisor(store, sink)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := supervisor.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	defer func() {
		select {
		case <-sink.release:
		default:
			close(sink.release)
		}
	}()
	if err := supervisor.Activate(t.Context(), store.newActivation(record, "install", nil)); err != nil {
		t.Fatal(err)
	}
	pid := waitForTestPID(t, pidPath)
	supervisor.mu.RLock()
	child := supervisor.children[record.InstallationID]
	supervisor.mu.RUnlock()
	if err := supervisor.Dispatch(record.InstallationID, protocol.JobRequest{RequestContractVersion: protocol.RequestContractVersion, JobID: "job", AttemptToken: "attempt", Input: json.RawMessage(`{}`), Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sink.event:
	case <-time.After(5 * time.Second):
		t.Fatal("child did not emit progress")
	}
	if err := os.WriteFile(completionGate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-child.processDone:
	case <-time.After(5 * time.Second):
		t.Fatal("parent exit waited for descendant stdout EOF")
	}
	deadline := time.Now().Add(5 * time.Second)
	for processRunning(pid) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if processRunning(pid) {
		t.Fatal("parent exit did not clean up descendant")
	}
	close(sink.release)
	select {
	case completion := <-sink.done:
		if completion.Status != "success" {
			t.Fatalf("buffered terminal frame lost: %+v", completion)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("buffered completion did not drain")
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		if guardCleanupMethod() == "best-effort" {
			selected, _ := store.Connector(record.InstallationID)
			if held(selected) {
				supervisor.mu.RLock()
				unchanged := supervisor.children[record.InstallationID] == child
				supervisor.mu.RUnlock()
				if !unchanged {
					t.Fatal("best-effort parent exit automatically replaced its child")
				}
				if err := supervisor.Start(t.Context(), record.InstallationID); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("automatic best-effort replacement = %v", err)
				}
				if err := supervisor.Activate(t.Context(), store.newActivation(selected, "start", nil)); err != nil {
					t.Fatalf("intentional best-effort replacement = %v", err)
				}
			}
		}
		supervisor.mu.RLock()
		restarted := supervisor.children[record.InstallationID] != child
		supervisor.mu.RUnlock()
		if restarted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("parent exit did not recover connector")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func stageSupervisorTestConnector(t *testing.T, store *Store, id string, settings json.RawMessage) ConnectorRecord {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewArtifactInstaller(store, nil).StageLocal(t.Context(), LocalArtifactInput{InstallationID: id, SourcePath: executable, DisplayName: "Supervisor helper", Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func waitForTestPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		body, err := os.ReadFile(path)
		if err == nil {
			pid, parseErr := strconv.Atoi(string(body))
			if parseErr == nil && pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("descendant PID was not written: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
