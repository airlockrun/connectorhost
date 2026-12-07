package connectorhost

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/airlockrun/agentsdk/connector/protocol"
	"github.com/google/uuid"
)

func TestActivationReceiptSurvivesSupersessionAndRemoval(t *testing.T) {
	for _, operation := range []string{"supersede", "remove"} {
		t.Run(operation, func(t *testing.T) {
			root := t.TempDir()
			store, err := OpenStore(root)
			if err != nil {
				t.Fatal(err)
			}
			record := inventoryTestRecord(inventoryID)
			attempt := protocol.ActiveAttempt{JobID: uuid.NewString(), AttemptToken: uuid.NewString()}
			record = store.newActivation(record, "install", &attempt)
			if err := store.beginActivation(record); err != nil {
				t.Fatal(err)
			}
			if err := store.settleActivation(record, errors.New("deterministic readiness failure")); err != nil {
				t.Fatal(err)
			}
			current, _ := store.Connector(inventoryID)
			expected := *current.Activation.Receipt
			host := newTestHost(store, nil)
			if err := host.mirrorActivationReceipts(); err != nil {
				t.Fatal(err)
			}
			if operation == "remove" {
				if err := store.RemoveLocalConnector(inventoryID); err != nil {
					t.Fatal(err)
				}
			} else {
				next := store.newActivation(current, "start", nil)
				if err := store.beginActivation(next); err != nil {
					t.Fatal(err)
				}
				if err := store.settleActivation(next, context.Canceled); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Remove(store.managementOutcomePath(attempt.JobID)); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = OpenStore(root)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			host = newTestHost(store, nil)
			if err := host.mirrorActivationReceipts(); err != nil {
				t.Fatal(err)
			}
			outcome, found, err := store.loadManagementOutcome(attempt.JobID)
			if err != nil || !found {
				t.Fatalf("reconstructed receipt: %v, %v", found, err)
			}
			actual := protocol.HostManagementCompletion{JobID: outcome.JobID, AttemptToken: outcome.AttemptToken, Status: outcome.Status, Output: outcome.Output, Error: outcome.Error, InventoryRevision: outcome.InventoryRevision}
			if !reflect.DeepEqual(actual, expected) {
				t.Fatalf("historical completion changed: %+v != %+v", actual, expected)
			}
			wrong := outcome
			wrong.AttemptToken = uuid.NewString()
			if err := host.acknowledgeManagementOutcome(wrong); err == nil {
				t.Fatal("foreign acknowledgment released historical receipt")
			}
			if err := host.acknowledgeManagementOutcome(outcome); err != nil {
				t.Fatal(err)
			}
			if len(store.state.ActivationReceipts) != 0 {
				t.Fatal("exact acknowledgment did not release retained receipt")
			}
			if len(store.state.Executions) != 0 {
				t.Fatal("receipt recovery executed native code")
			}
		})
	}
}

func TestSupervisionHoldDoesNotRewriteCommittedActivationInventory(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	attempt := protocol.ActiveAttempt{JobID: uuid.NewString(), AttemptToken: uuid.NewString()}
	record := store.newActivation(inventoryTestRecord(inventoryID), "install", &attempt)
	if err := store.beginActivation(record); err != nil {
		t.Fatal(err)
	}
	if err := store.settleActivation(record, nil); err != nil {
		t.Fatal(err)
	}
	committed := store.PendingInventoryMutations()[0]
	if err := store.holdUnverifiedSupervision(inventoryID, ErrProcessCleanupUncertain); err != nil {
		t.Fatal(err)
	}
	if got := store.PendingInventoryMutations(); len(got) != 1 || !inventoryMutationsEqual(got[0], committed) {
		t.Fatal("automatic cleanup hold rewrote or overtook committed remote inventory")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := newTestHost(store, nil)
	if err := host.mirrorActivationReceipts(); err != nil {
		t.Fatal(err)
	}
	outcome, found, err := store.loadManagementOutcome(attempt.JobID)
	if err != nil || !found || outcome.Status != "success" || outcome.InventoryRevision != committed.Revision {
		t.Fatalf("historical success receipt: %+v, %v", outcome, err)
	}
	if _, _, err := store.AcknowledgeInventoryMutation(committed, protocol.HostConnectorInventoryMutationResponse{InstallationID: inventoryID, AcknowledgedRevision: committed.Revision}); err != nil {
		t.Fatal(err)
	}
	latest := store.PendingInventoryMutations()
	if len(latest) != 1 || latest[0].Revision <= committed.Revision || latest[0].ManagementAttempt != nil || latest[0].Activation == nil || !latest[0].Activation.RecoveryRequired {
		t.Fatalf("hold did not become the next independent observation: %+v", latest)
	}
	heldRecord, _ := store.Connector(inventoryID)
	if !held(heldRecord) || heldRecord.ObservationPending || heldRecord.InventoryAcknowledged {
		t.Fatal("old success acknowledgment cleared/acknowledged the supervision hold")
	}
	if err := host.acknowledgeManagementOutcome(outcome); err != nil {
		t.Fatal(err)
	}
	if current, _ := store.Connector(inventoryID); !held(current) {
		t.Fatal("historical completion acknowledgment released the current cleanup hold")
	}
}
