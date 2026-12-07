package connectorhost

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/airlockrun/agentsdk/connector/protocol"
	"github.com/google/uuid"
)

func TestActivationPreservesBestEffortQualifierAcrossSupersession(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	prior := store.newActivation(inventoryTestRecord(inventoryID), "start", nil)
	prior.Activation.Observation.BestEffortCleanup = true
	prior.Activation.Observation.OldProcess = "unknown"
	if err := store.beginActivation(prior); err != nil {
		t.Fatal(err)
	}
	if err := store.settleActivation(prior, nil); err != nil {
		t.Fatal(err)
	}
	selected, _ := store.Connector(inventoryID)
	next := store.newActivation(selected, "start", nil)
	if !next.Activation.Observation.BestEffortCleanup {
		t.Fatal("new containment capability fabricated proof for older residual descendants")
	}
	if err := store.holdUnverifiedSupervision(inventoryID, ErrProcessCleanupUncertain); err != nil {
		t.Fatal(err)
	}
	held, _ := store.Connector(inventoryID)
	if held.Activation == nil || !held.Activation.Observation.BestEffortCleanup || !held.Activation.Observation.RecoveryRequired {
		t.Fatal("supervision hold lost residual-descendant qualifier")
	}
}

func TestActivationSettlementPreservesFailureStageAndReceipt(t *testing.T) {
	for _, test := range []struct {
		stage string
		cause error
		want  string
	}{
		{"stopping", errors.New("stop failed"), "stopping"},
		{"launching", errors.New("launch failed"), "launching"},
		{"readiness", errors.New("readiness failed"), "readiness"},
		{"commit", errors.New("commit failed"), "commit"},
		{"readiness", ErrProcessCleanupUncertain, "cleanup"},
	} {
		t.Run(test.stage+"/"+test.want, func(t *testing.T) {
			root := t.TempDir()
			store, err := OpenStore(root)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			attempt := &protocol.ActiveAttempt{JobID: uuid.NewString(), AttemptToken: uuid.NewString()}
			record := store.newActivation(inventoryTestRecord(inventoryID), "install", attempt)
			record.Activation.Observation.Stage = test.stage
			if err := store.beginActivation(record); err != nil {
				t.Fatal(err)
			}
			if err := store.settleActivation(record, test.cause); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = OpenStore(root)
			if err != nil {
				t.Fatal(err)
			}
			persisted, _ := store.Connector(inventoryID)
			activation := persisted.Activation
			if !held(persisted) || activation.Observation.Stage != test.want || activation.Observation.Phase != "failed" || activation.Observation.OperationID != record.Activation.Observation.OperationID {
				t.Fatalf("incorrect durable failed observation: %+v", activation)
			}
			if activation.Receipt == nil || activation.Receipt.Status != "error" || activation.Receipt.JobID != attempt.JobID || activation.Receipt.AttemptToken != attempt.AttemptToken || activation.Receipt.InventoryRevision == 0 {
				t.Fatalf("exact failed receipt lost: %+v", activation.Receipt)
			}
			mutations := store.PendingInventoryMutations()
			if len(mutations) != 1 || mutations[0].Activation == nil || mutations[0].Activation.Stage != test.want {
				t.Fatalf("incorrect public failure stage: %+v", mutations)
			}
		})
	}
}

func TestActivationSettlementPersistenceFailureRetainsDurableIntent(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := store.newActivation(inventoryTestRecord(inventoryID), "install", nil)
	record.Activation.Observation.Stage = "commit"
	if err := store.beginActivation(record); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(store.Root(), "host.json")
	if err := os.Rename(state, state+".retained"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.settleActivation(record, nil); !errors.Is(err, ErrActivationPersistence) {
		t.Fatalf("settlement write fault = %v", err)
	}
	durable, _ := store.Connector(inventoryID)
	if !held(durable) || durable.Activation.Observation.Phase != "activating" || durable.Activation.Observation.Stage != "commit" || durable.Activation.Receipt != nil || len(store.PendingInventoryMutations()) != 0 {
		t.Fatalf("persistence fault fabricated a terminal result: %+v", durable.Activation)
	}
}

func TestBoundedActivationErrorPreservesUTF8AndProtocolLimit(t *testing.T) {
	for _, text := range []string{"short", strings.Repeat("ж", 100), strings.Repeat("a", 127) + "\xff"} {
		message := boundedActivationError(errors.New(text))
		if !utf8.ValidString(message) || len(message) > protocol.MaxHostedStatusErrorBytes {
			t.Fatalf("invalid bounded diagnostic %q", message)
		}
	}
}

func TestMigrationCheckpointsUnattributedInterruptedNativeExecution(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.saveManagementOutcome(managementOutcome{JobID: uuid.NewString(), AttemptToken: uuid.NewString(), Kind: protocol.HostWorkConnectorInstall, ConnectorID: inventoryID, Status: "running"}); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.state.Version = 3
	err = store.saveLocked()
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		store, err = OpenStore(root)
		if err != nil {
			t.Fatal(err)
		}
		boot, err := guardBootID()
		if err != nil {
			t.Fatal(err)
		}
		if store.state.UncontainedBootID != boot || len(store.Connectors()) != 0 {
			t.Fatal("migration lost unknown execution or fabricated an installed manifest")
		}
		command := exec.Command(os.Args[0])
		if _, err := store.prepareExecution(command, otherInventoryID, "inspection", true); !errors.Is(err, ErrProcessCleanupUncertain) {
			t.Fatalf("unattributed upgrade execution authorized native code: %v", err)
		}
		if len(store.state.Executions) != 0 {
			t.Fatal("blocked migration created a native execution attempt")
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRemovalReleasesBoundedInspectionEvidence(t *testing.T) {
	for _, installed := range []bool{false, true} {
		t.Run(map[bool]string{true: "installed", false: "inspection-only"}[installed], func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if installed {
				if err := store.PutLocalConnector(inventoryTestRecord(inventoryID)); err != nil {
					t.Fatal(err)
				}
			}
			store.mu.Lock()
			store.state.Inspections = make(map[string]ArtifactInspection)
			for i := 0; i < protocol.MaxHostedConnectors; i++ {
				id := uuid.NewString()
				if i == 0 {
					id = inventoryID
				}
				store.state.Inspections[id] = ArtifactInspection{OperationID: uuid.NewString(), Digest: strings.Repeat("a", 64), StartedAt: time.Now().UTC()}
			}
			err = store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.recordInspection(otherInventoryID, strings.Repeat("b", 64)); err == nil {
				t.Fatal("inspection capacity did not enforce its bound")
			}
			if err := newTestHost(store, nil).Remove(t.Context(), inventoryID); err != nil {
				t.Fatal(err)
			}
			if len(store.state.Inspections) != protocol.MaxHostedConnectors-1 {
				t.Fatal("explicit removal leaked inspection capacity")
			}
			if err := store.recordInspection(otherInventoryID, strings.Repeat("b", 64)); err != nil {
				t.Fatalf("released inspection capacity unavailable: %v", err)
			}
			if pending := store.PendingInventoryMutations(); len(pending) != 1 || pending[0].Kind != protocol.HostConnectorMutationRemove {
				t.Fatalf("local evidence removal lost the inventory tombstone: %+v", pending)
			}
		})
	}
}

func TestStagingCleanupRetainsBytesUntilExactInspectionCleanup(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.recordInspection(inventoryID, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(store.Root(), "connectors", inventoryID, "staging", "candidate")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("retained candidate bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	boot, err := guardBootID()
	if err != nil {
		t.Fatal(err)
	}
	execution := ExecutionRecord{ID: uuid.NewString(), InstallationID: inventoryID, Purpose: "inspection", BootID: boot, GuardPID: os.Getpid(), GuardIdentity: "exact-birth", Armed: true, Executable: os.Args[0], CleanupMethod: "best-effort"}
	store.mu.Lock()
	store.state.Executions = map[string]ExecutionRecord{executionKey(inventoryID, "inspection"): execution}
	err = store.saveLocked()
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	host := newTestHost(store, nil)
	host.cleanupStagingFailure(inventoryID, ConnectorRecord{}, false)
	host.CleanupStaging()
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("uncertain cleanup discarded native recovery bytes: %v", err)
	}
	if _, err := store.removeUninstalledEvidence(inventoryID, true); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("unwitnessed inspection removal = %v", err)
	}
	witness := execution
	witness.CleanupAttempted = true
	if err := os.MkdirAll(filepath.Dir(store.executionPath(execution.ID)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeExecutionRecord(store.executionPath(execution.ID), witness); err != nil {
		t.Fatal(err)
	}
	host.CleanupStaging()
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("automatic staging cleanup accepted best-effort uncertainty", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := host.Remove(ctx, inventoryID); !errors.Is(err, ErrProcessCleanupUncertain) {
		t.Fatalf("explicit removal accepted uncertain cleanup: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("explicit removal discarded uncertain evidence: %v", err)
	}
	witness.CleanupMethod, witness.Stopped = "verified", true
	execution.CleanupMethod = "verified"
	store.mu.Lock()
	store.state.Executions[executionKey(inventoryID, "inspection")] = execution
	err = store.saveLocked()
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExecutionRecord(store.executionPath(execution.ID), witness); err != nil {
		t.Fatal(err)
	}
	if err := host.Remove(t.Context(), inventoryID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("intentional evidence removal did not remove retained staging: %v", err)
	}
	if len(store.state.Inspections) != 0 || len(store.state.Executions) != 0 {
		t.Fatal("intentional removal leaked native evidence")
	}
}
