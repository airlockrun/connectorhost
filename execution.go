package connectorhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

// ExecutionRecord binds native execution to a host-owned cleanup witness. Guard
// identity is persisted before the gate permits any connector instructions.
type ExecutionRecord struct {
	ID               string   `json:"id"`
	InstallationID   string   `json:"installationId"`
	Purpose          string   `json:"purpose"`
	BootID           string   `json:"bootId"`
	GuardPID         int      `json:"guardPid,omitempty"`
	GuardIdentity    string   `json:"guardIdentity,omitempty"`
	Armed            bool     `json:"armed"`
	Executable       string   `json:"executable"`
	Arguments        []string `json:"arguments,omitempty"`
	Directory        string   `json:"directory"`
	Stopped          bool     `json:"stopped"`
	CleanupMethod    string   `json:"cleanupMethod"`
	CleanupAttempted bool     `json:"cleanupAttempted"`
	Error            string   `json:"error,omitempty"`
}

type ownedExecution struct {
	store          *Store
	record         ExecutionRecord
	path           string
	livenessReader *os.File
	livenessWriter *os.File
}

func (execution *ownedExecution) close() {
	_ = execution.livenessReader.Close()
	_ = execution.livenessWriter.Close()
}

func (execution *ownedExecution) stop() error { return execution.livenessWriter.Close() }

func executionKey(id, purpose string) string { return id + "/" + purpose }
func (s *Store) executionPath(id string) string {
	return filepath.Join(s.root, "management", "executions", id+".json")
}

func (s *Store) prepareExecution(command *exec.Cmd, id, purpose string, intentional bool) (*ownedExecution, error) {
	if err := guardSupported(); err != nil {
		return nil, err
	}
	if err := validateInstallationID(id); err != nil {
		return nil, err
	}
	if purpose != "inspection" && purpose != "runtime" {
		return nil, errors.New("connectorhost: invalid native execution purpose")
	}
	boot, err := guardBootID()
	if err != nil {
		return nil, err
	}
	operation, err := NewInstallationID()
	if err != nil {
		return nil, err
	}
	record := ExecutionRecord{ID: operation, InstallationID: id, Purpose: purpose, BootID: boot, Executable: command.Path, Arguments: append([]string(nil), command.Args[1:]...), Directory: command.Dir, CleanupMethod: guardCleanupMethod()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.UncontainedBootID == boot {
		return nil, errors.Join(ErrProcessCleanupUncertain, errors.New("connectorhost: uncontained upgrade execution has no installation identity; reboot after the persisted state-root checkpoint before native recovery"))
	}
	key := executionKey(id, purpose)
	if current := s.state.Connectors[id]; current != nil {
		if err := verifyUncontainedCleanup(*current, boot); err != nil {
			return nil, err
		}
	}
	previous, exists := s.state.Executions[key]
	if exists {
		if err := s.verifyExecutionCleanup(previous, intentional); err != nil {
			return nil, err
		}
	}
	if !exists && len(s.state.Executions) >= 2*protocol.MaxHostedConnectors {
		return nil, errors.New("connectorhost: native execution evidence limit reached")
	}
	if err := os.MkdirAll(filepath.Dir(s.executionPath(operation)), 0o700); err != nil {
		return nil, err
	}
	if err := writeExecutionRecord(s.executionPath(operation), record); err != nil {
		return nil, err
	}
	candidate := s.state
	candidate.Executions = cloneExecutions(s.state.Executions)
	candidate.Executions[key] = record
	if err := s.saveStateLocked(candidate); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	s.state = candidate
	if exists {
		_ = os.Remove(s.executionPath(previous.ID))
	}
	hostExecutable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	command.Path = hostExecutable
	command.Args = []string{hostExecutable, "__airlock_guard", s.executionPath(operation)}
	configureGuardCommand(command)
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	handle, err := inheritGuardLiveness(command, reader)
	if err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, err
	}
	if command.Env == nil {
		command.Env = os.Environ()
	}
	command.Env = append(command.Env, "AIRLOCK_EXECUTION_LIVENESS="+strconv.FormatUint(handle, 10))
	return &ownedExecution{store: s, record: record, path: s.executionPath(operation), livenessReader: reader, livenessWriter: writer}, nil
}

func cloneExecutions(source map[string]ExecutionRecord) map[string]ExecutionRecord {
	copy := make(map[string]ExecutionRecord, len(source)+1)
	for key, value := range source {
		copy[key] = value
	}
	return copy
}

func writeExecutionRecord(path string, record ExecutionRecord) error {
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return atomicWrite(path, append(body, '\n'), 0o600)
}

func readExecutionRecord(path string) (ExecutionRecord, error) {
	file, err := os.Open(path)
	if err != nil {
		return ExecutionRecord{}, err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	if err != nil {
		return ExecutionRecord{}, err
	}
	if len(body) > 64<<10 {
		return ExecutionRecord{}, errors.New("connectorhost: native execution witness exceeds its limit")
	}
	var record ExecutionRecord
	if err := strictJSON(body, &record); err != nil {
		return record, err
	}
	return record, validateExecutionRecord(record)
}

func validateExecutionRecord(record ExecutionRecord) error {
	if record.CleanupMethod != "verified" && record.CleanupMethod != "best-effort" {
		return errors.New("connectorhost: native execution cleanup method is required")
	}
	if record.CleanupMethod == "best-effort" && record.Stopped {
		return errors.New("connectorhost: best-effort cleanup cannot claim a stopped process tree")
	}
	if validateInstallationID(record.ID) != nil || validateInstallationID(record.InstallationID) != nil || record.BootID == "" || len(record.BootID) > 128 || record.Executable == "" || !filepath.IsAbs(record.Executable) || record.GuardPID < 0 || (record.Purpose != "runtime" && record.Purpose != "inspection") || record.Armed != (record.GuardPID > 0 && record.GuardIdentity != "") {
		return errors.New("connectorhost: invalid native execution witness")
	}
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if len(body) > 64<<10 {
		return errors.New("connectorhost: native execution witness exceeds its limit")
	}
	return nil
}

func (execution *ownedExecution) started(command *exec.Cmd, input io.WriteCloser) error {
	if err := execution.arm(command); err != nil {
		return err
	}
	// This byte is consumed by the host helper, not the connector child protocol.
	_, err := input.Write([]byte{1})
	return err
}

func (execution *ownedExecution) arm(command *exec.Cmd) error {
	_ = execution.livenessReader.Close()
	identity, err := guardIdentity(command.Process.Pid)
	if err != nil {
		return err
	}
	execution.record.GuardPID, execution.record.GuardIdentity, execution.record.Armed = command.Process.Pid, identity, true
	s := execution.store
	s.mu.Lock()
	candidate := s.state
	candidate.Executions = cloneExecutions(s.state.Executions)
	candidate.Executions[executionKey(execution.record.InstallationID, execution.record.Purpose)] = execution.record
	err = s.saveStateLocked(candidate)
	if err == nil {
		s.state = candidate
	}
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	if err := writeExecutionRecord(execution.path, execution.record); err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	return nil
}

func (s *Store) verifyExecutionStopped(expected ExecutionRecord) error {
	return s.verifyExecutionCleanup(expected, false)
}

func (s *Store) verifyExecutionCleanup(expected ExecutionRecord, intentional bool) error {
	boot, err := guardBootID()
	if err != nil {
		return err
	}
	if boot != expected.BootID {
		return nil
	} // A kernel boot boundary excludes every prior native process.
	if !expected.Armed {
		return nil
	} // No gate can be written before the durable armed record.
	actual, err := readExecutionRecord(s.executionPath(expected.ID))
	if err != nil {
		return errors.Join(ErrProcessCleanupUncertain, err)
	}
	if actual.ID != expected.ID || actual.InstallationID != expected.InstallationID || actual.Purpose != expected.Purpose || actual.BootID != expected.BootID || actual.GuardPID != expected.GuardPID || actual.GuardIdentity != expected.GuardIdentity || actual.Executable != expected.Executable || actual.Directory != expected.Directory || actual.CleanupMethod != expected.CleanupMethod || !slices.Equal(actual.Arguments, expected.Arguments) || !actual.Armed {
		return fmt.Errorf("%w: execution %s lacks an exact host cleanup witness; wait for its guard or reboot this host; never signal an unverified PID", ErrProcessCleanupUncertain, expected.ID)
	}
	if actual.Stopped && actual.CleanupMethod == "verified" {
		return nil
	}
	if intentional && actual.CleanupMethod == "best-effort" && actual.CleanupAttempted && actual.Error == "" {
		return nil
	}
	return fmt.Errorf("%w: execution %s lacks verified process-tree cleanup (attempted=%t, guard error=%q); retain evidence; intentional best-effort recovery requires an exact completed attempt receipt", ErrProcessCleanupUncertain, expected.ID, actual.CleanupAttempted, actual.Error)
}

func (execution *ownedExecution) waitCleanup(ctx context.Context, intentional bool) error {
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		err := execution.store.verifyExecutionCleanup(execution.record, intentional)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ErrProcessCleanupUncertain, err, ctx.Err())
		case <-tick.C:
		}
	}
}

func (s *Store) verifyInstallationCleanup(ctx context.Context, id string, intentional bool) error {
	boot, err := guardBootID()
	if err != nil {
		return err
	}
	s.mu.RLock()
	if s.state.UncontainedBootID == boot {
		s.mu.RUnlock()
		return errors.Join(ErrProcessCleanupUncertain, errors.New("connectorhost: state-root upgrade cleanup requires a reboot after its persisted checkpoint"))
	}
	if current := s.state.Connectors[id]; current != nil {
		if err := verifyUncontainedCleanup(*current, boot); err != nil {
			s.mu.RUnlock()
			return err
		}
	}
	var records []ExecutionRecord
	for _, record := range s.state.Executions {
		if record.InstallationID == id {
			records = append(records, record)
		}
	}
	s.mu.RUnlock()
	for _, record := range records {
		execution := ownedExecution{store: s, record: record, path: s.executionPath(record.ID)}
		if err := execution.waitCleanup(ctx, intentional); err != nil {
			return err
		}
	}
	return nil
}

func verifyUncontainedCleanup(record ConnectorRecord, boot string) error {
	if record.UncontainedBootID != "" && record.UncontainedBootID == boot {
		return fmt.Errorf("%w: installation %s has uncontained native execution; reboot this host after its persisted migration checkpoint, then inspect and explicitly start the selected digest", ErrProcessCleanupUncertain, record.InstallationID)
	}
	return nil
}

func (s *Store) removeNativeEvidence(state *persistedState, id string) ([]string, error) {
	boot, err := guardBootID()
	if err != nil {
		return nil, err
	}
	if state.UncontainedBootID == boot {
		return nil, errors.Join(ErrProcessCleanupUncertain, errors.New("connectorhost: uncontained upgrade execution requires a reboot after its state-root checkpoint"))
	}
	if current := state.Connectors[id]; current != nil {
		if err := verifyUncontainedCleanup(*current, boot); err != nil {
			return nil, err
		}
	}
	state.Executions = cloneExecutions(state.Executions)
	var paths []string
	for key, record := range state.Executions {
		if record.InstallationID != id {
			continue
		}
		if err := s.verifyExecutionStopped(record); err != nil {
			return nil, err
		}
		paths = append(paths, s.executionPath(record.ID))
		delete(state.Executions, key)
	}
	state.Inspections = cloneInspections(state.Inspections)
	delete(state.Inspections, id)
	return paths, nil
}

func (s *Store) verifyInspectionCleanup(id string, intentional bool) error {
	boot, err := guardBootID()
	if err != nil {
		return err
	}
	s.mu.RLock()
	if s.state.UncontainedBootID == boot {
		s.mu.RUnlock()
		return errors.Join(ErrProcessCleanupUncertain, errors.New("connectorhost: retain upgrade staging until the persisted reboot boundary"))
	}
	if current := s.state.Connectors[id]; current != nil {
		if err := verifyUncontainedCleanup(*current, boot); err != nil {
			s.mu.RUnlock()
			return err
		}
	}
	record, exists := s.state.Executions[executionKey(id, "inspection")]
	s.mu.RUnlock()
	if !exists {
		return nil
	}
	return s.verifyExecutionCleanup(record, intentional)
}

func (s *Store) hasExecutionEvidence(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if current := s.state.Connectors[id]; current != nil && current.UncontainedBootID != "" {
		boot, err := guardBootID()
		return err == nil && boot != current.UncontainedBootID
	}
	_, exists := s.state.Executions[executionKey(id, "runtime")]
	return exists
}

// RunExecutionGuard is an internal host mode. Its stdin gate and liveness are
// owned by the daemon. Connector stdin is a distinct pipe, never a gate handle.
func RunExecutionGuard(path string, input io.Reader, output, errorOutput *os.File) int {
	handle, err := strconv.ParseUint(os.Getenv("AIRLOCK_EXECUTION_LIVENESS"), 10, 64)
	if err != nil {
		fmt.Fprintln(errorOutput, "connectorhost: missing execution liveness handle")
		return 1
	}
	_ = os.Unsetenv("AIRLOCK_EXECUTION_LIVENESS")
	liveness := os.NewFile(uintptr(handle), "execution-liveness")
	if liveness == nil {
		fmt.Fprintln(errorOutput, "connectorhost: invalid execution liveness handle")
		return 1
	}
	defer liveness.Close()
	parentGone := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, liveness); close(parentGone) }()
	if err := guardSupported(); err != nil {
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	var gate [1]byte
	_, gateErr := io.ReadFull(input, gate[:])
	record, err := readExecutionRecord(path)
	if err != nil {
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	boot, err := guardBootID()
	if err != nil {
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	identity, err := guardIdentity(os.Getpid())
	if err != nil {
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	if record.Armed && (record.GuardPID != os.Getpid() || record.GuardIdentity != identity || record.BootID != boot) {
		fmt.Fprintln(errorOutput, "connectorhost: execution guard identity mismatch")
		return 1
	}
	if gateErr != nil {
		record.Stopped = record.CleanupMethod == "verified"
		record.CleanupAttempted = true
		_ = writeExecutionRecord(path, record)
		return 1
	}
	if gate[0] != 1 || !record.Armed || record.GuardPID != os.Getpid() || record.GuardIdentity != identity || record.BootID != boot {
		fmt.Fprintln(errorOutput, "connectorhost: execution guard identity/gate mismatch")
		return 1
	}
	if record.CleanupMethod != guardCleanupMethod() {
		fmt.Fprintln(errorOutput, "connectorhost: cleanup capability changed before native execution")
		return 1
	}
	if err := initializeGuard(record.CleanupMethod); err != nil {
		record.Stopped = record.CleanupMethod == "verified"
		record.Error = boundedActivationError(err)
		_ = writeExecutionRecord(path, record)
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	command := exec.Command(record.Executable, record.Arguments...)
	command.Dir = record.Directory
	configureGuardChild(command, record.CleanupMethod)
	childInput, err := command.StdinPipe()
	if err != nil {
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	command.Stdout, command.Stderr = output, errorOutput
	if err := command.Start(); err != nil {
		record.Stopped = record.CleanupMethod == "verified"
		record.Error = boundedActivationError(err)
		_ = writeExecutionRecord(path, record)
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	go func() { _, _ = io.Copy(childInput, input); _ = childInput.Close() }()
	exitCode, err := superviseGuardTree(command, parentGone, record.CleanupMethod)
	if err != nil {
		record.Error = boundedActivationError(err)
		_ = writeExecutionRecord(path, record)
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	record.CleanupAttempted = true
	record.Stopped = record.CleanupMethod == "verified"
	record.Error = ""
	if err := writeExecutionRecord(path, record); err != nil {
		fmt.Fprintln(errorOutput, err)
		return 1
	}
	return exitCode
}
