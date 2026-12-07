package connectorhost

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestDarwinExecutionRequiresVerifiedContainment(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	command := exec.Command(os.Args[0])
	if _, err := store.prepareExecution(command, inventoryID, "runtime"); err == nil || !strings.Contains(err.Error(), "verified process-tree cleanup is unavailable") {
		t.Fatalf("unverified native execution admitted: %v", err)
	}
	if len(store.state.Executions) != 0 {
		t.Fatal("unsupported containment created execution intent")
	}
}
