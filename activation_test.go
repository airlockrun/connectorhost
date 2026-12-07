package connectorhost

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/airlockrun/agentsdk/connector/protocol"
	"github.com/google/uuid"
)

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
