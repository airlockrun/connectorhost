package connectorhost

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

func TestRemoveManagementOutcomeRequiresExactTerminalPayload(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*managementOutcome)
		remove bool
	}{
		{name: "exact", remove: true},
		{name: "canonical output", change: func(outcome *managementOutcome) {
			outcome.Output = json.RawMessage(`{ "value": {"b":2, "a":1}, "exitCode":0 }`)
		}, remove: true},
		{name: "replacement attempt", change: func(outcome *managementOutcome) { outcome.AttemptToken = "replacement" }},
		{name: "running replacement", change: func(outcome *managementOutcome) {
			outcome.AttemptToken, outcome.Status, outcome.ProcessID = "replacement", "running", 42
		}},
		{name: "running same attempt", change: func(outcome *managementOutcome) { outcome.Status, outcome.ProcessID = "running", 42 }},
		{name: "changed status", change: func(outcome *managementOutcome) { outcome.Status = "canceled" }},
		{name: "changed error", change: func(outcome *managementOutcome) { outcome.Error = "different result" }},
		{name: "changed output", change: func(outcome *managementOutcome) { outcome.Output = json.RawMessage(`{"exitCode":1}`) }},
		{name: "changed revision", change: func(outcome *managementOutcome) { outcome.InventoryRevision++ }},
		{name: "changed kind", change: func(outcome *managementOutcome) { outcome.Kind = protocol.HostWorkConnectorRemove }},
		{name: "changed installation", change: func(outcome *managementOutcome) { outcome.ConnectorID = inventoryID }},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			expected := managementOutcome{JobID: "job", AttemptToken: "attempt", Kind: protocol.HostWorkShell, Status: "success", Output: json.RawMessage(`{"exitCode":0,"value":{"a":1,"b":2}}`)}
			current := expected
			if test.change != nil {
				test.change(&current)
			}
			if err := store.saveManagementOutcome(current); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(store.managementOutcomePath(expected.JobID))
			if err != nil {
				t.Fatal(err)
			}
			if err := store.removeManagementOutcome(expected); err != nil {
				t.Fatal(err)
			}
			_, found, err := store.loadManagementOutcome(expected.JobID)
			if err != nil || found == test.remove {
				t.Fatalf("journal found=%t after acknowledgment, remove=%t, error=%v", found, test.remove, err)
			}
			if found {
				after, err := os.ReadFile(store.managementOutcomePath(expected.JobID))
				if err != nil || !bytes.Equal(before, after) {
					t.Fatalf("nonmatching journal changed: %s, %v", after, err)
				}
			}
		})
	}
}

func TestRemoveManagementOutcomeRejectsRunningAcknowledgment(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	outcome := managementOutcome{JobID: "running", AttemptToken: "attempt", Kind: protocol.HostWorkShell, Status: "running", ProcessID: 42}
	if err := store.saveManagementOutcome(outcome); err != nil {
		t.Fatal(err)
	}
	if err := store.removeManagementOutcome(outcome); err == nil {
		t.Fatal("running execution accepted as a terminal acknowledgment")
	}
	if _, found, err := store.loadManagementOutcome(outcome.JobID); err != nil || !found {
		t.Fatalf("running execution journal lost: %t, %v", found, err)
	}
}
