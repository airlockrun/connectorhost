package connectorhost

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

const stateVersion = 4

const resetMarkerName = ".resetting"

const resetMarkerMagic = "airlock-host-state-reset-v1"

type resetMarker struct {
	Magic string `json:"magic"`
	Root  string `json:"root"`
	Nonce string `json:"nonce"`
}

var ErrStateLocked = errors.New("connectorhost: state directory is locked")

var installationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type ConnectorRecord struct {
	ObservationPending     bool               `json:"observationPending,omitempty"`
	UncontainedBootID      string             `json:"uncontainedBootId,omitempty"`
	Activation             *ActivationRecord  `json:"activation,omitempty"`
	AcknowledgedRevision   uint64             `json:"acknowledgedRevision,omitempty"`
	InstallationID         string             `json:"installationId"`
	DisplayName            string             `json:"displayName,omitempty"`
	ActiveDigest           string             `json:"activeDigest"`
	PreviousDigest         string             `json:"previousDigest,omitempty"`
	Filename               string             `json:"filename"`
	PreviousFilename       string             `json:"previousFilename,omitempty"`
	Settings               json.RawMessage    `json:"settings"`
	PreviousSettings       json.RawMessage    `json:"previousSettings,omitempty"`
	StorageOrigins         []string           `json:"storageOrigins,omitempty"`
	PreviousStorageOrigins []string           `json:"previousStorageOrigins,omitempty"`
	Manifest               protocol.Manifest  `json:"manifest"`
	PreviousManifest       *protocol.Manifest `json:"previousManifest,omitempty"`
	InstalledAt            time.Time          `json:"installedAt"`
	InventoryAcknowledged  bool               `json:"inventoryAcknowledged,omitempty"`
}

type persistedState struct {
	UncontainedBootID         string                                                    `json:"uncontainedBootId,omitempty"`
	Version                   int                                                       `json:"version"`
	HostID                    string                                                    `json:"hostId,omitempty"`
	AirlockURL                string                                                    `json:"airlockUrl,omitempty"`
	Credential                string                                                    `json:"credential,omitempty"`
	AccessMode                AccessMode                                                `json:"accessMode"`
	MutationRevision          uint64                                                    `json:"mutationRevision,omitempty"`
	Connectors                map[string]*ConnectorRecord                               `json:"connectors"`
	PendingInventoryMutations map[string]protocol.HostConnectorInventoryMutationRequest `json:"pendingInventoryMutations,omitempty"`
	Inspections               map[string]ArtifactInspection                             `json:"inspections,omitempty"`
	Executions                map[string]ExecutionRecord                                `json:"executions,omitempty"`
	ActivationReceipts        map[string]managementOutcome                              `json:"activationReceipts,omitempty"`
}

type Store struct {
	root  string
	lock  processLock
	mu    sync.RWMutex
	state persistedState
}

func OpenStore(root string) (*Store, error) {
	if err := prepareStateRoot(root); err != nil {
		return nil, err
	}
	stateRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("connectorhost: open state directory: %w", err)
	}
	lock, err := acquireProcessLock(filepath.Join(root, ".lock"))
	if err != nil {
		_ = stateRoot.Close()
		return nil, fmt.Errorf("connectorhost: lock state directory: %w", err)
	}
	defer stateRoot.Close()
	if err := requireRootAtPath(stateRoot, root); err != nil {
		_ = lock.Close()
		return nil, err
	}
	if marked, err := hasValidResetMarker(stateRoot, root); err != nil {
		_ = lock.Close()
		return nil, err
	} else if marked {
		if err := resetStateLocked(stateRoot); err != nil {
			_ = lock.Close()
			return nil, fmt.Errorf("connectorhost: finish interrupted state reset: %w", err)
		}
	}
	store := &Store{root: root, lock: lock}
	if err := store.load(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return store, nil
}

// ResetState permanently removes enrollment, connectors, artifacts, child
// state, and queued outcomes from one stopped host state directory.
func ResetState(root string) error {
	if err := validateResetRoot(root); err != nil {
		return err
	}
	stateRoot, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("connectorhost: open state directory for reset: %w", err)
	}
	defer stateRoot.Close()
	lock, err := acquireProcessLock(filepath.Join(root, ".lock"))
	if err != nil {
		return fmt.Errorf("connectorhost: lock state directory for reset: %w", err)
	}
	defer lock.Close()
	if err := requireRootAtPath(stateRoot, root); err != nil {
		return err
	}
	if err := validateResetRoot(root); err != nil {
		return err
	}
	if err := requireRootAtPath(stateRoot, root); err != nil {
		return err
	}
	if err := validateResetContents(stateRoot, root); err != nil {
		return err
	}
	if _, err := resetStateEntries(stateRoot); err != nil {
		return err
	}
	if err := writeResetMarkerToRoot(stateRoot, root); err != nil {
		return fmt.Errorf("connectorhost: mark state reset: %w", err)
	}
	if err := resetStateLocked(stateRoot); err != nil {
		return fmt.Errorf("connectorhost: reset state: %w", err)
	}
	return nil
}

func prepareStateRoot(root string) error {
	if !filepath.IsAbs(root) {
		return errors.New("connectorhost: state directory must be absolute")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("connectorhost: state path must be a real directory")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return err
	}
	return secureDirectory(root)
}

func validateResetRoot(root string) error {
	if !filepath.IsAbs(root) {
		return errors.New("connectorhost: state directory must be absolute")
	}
	clean := filepath.Clean(root)
	volumeRoot := filepath.VolumeName(clean) + string(os.PathSeparator)
	if clean == filepath.Clean(volumeRoot) {
		return errors.New("connectorhost: refusing to reset a filesystem root")
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("connectorhost: inspect state directory for reset: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("connectorhost: state reset requires a real directory")
	}
	return secureDirectory(clean)
}

func validateResetContents(root *os.Root, path string) error {
	if marked, err := hasValidResetMarker(root, path); err != nil {
		return err
	} else if marked {
		return nil
	}
	info, err := root.Lstat("host.json")
	if err != nil {
		return fmt.Errorf("connectorhost: state reset requires an existing host.json: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("connectorhost: state reset requires a regular host.json")
	}
	body, err := root.ReadFile("host.json")
	if err != nil {
		return err
	}
	var state persistedState
	if err := strictJSON(body, &state); err != nil {
		return fmt.Errorf("connectorhost: state reset requires valid host state: %w", err)
	}
	if state.Version < 1 || state.Version > stateVersion || state.Connectors == nil {
		return errors.New("connectorhost: state reset requires recognized host state")
	}
	return nil
}

func hasValidResetMarker(root *os.Root, path string) (bool, error) {
	info, err := root.Lstat(resetMarkerName)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("connectorhost: invalid state reset marker")
	}
	body, err := root.ReadFile(resetMarkerName)
	if err != nil {
		return false, err
	}
	var marker resetMarker
	if err := strictJSON(body, &marker); err != nil {
		return false, errors.New("connectorhost: invalid state reset marker")
	}
	if marker.Magic != resetMarkerMagic || marker.Root != filepath.Clean(path) || len(marker.Nonce) != 32 {
		return false, errors.New("connectorhost: invalid state reset marker")
	}
	if _, err := hex.DecodeString(marker.Nonce); err != nil {
		return false, errors.New("connectorhost: invalid state reset marker")
	}
	return true, nil
}

func writeResetMarker(root string) error {
	stateRoot, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer stateRoot.Close()
	return writeResetMarkerToRoot(stateRoot, root)
}

func writeResetMarkerToRoot(root *os.Root, path string) error {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	nonceText := hex.EncodeToString(nonce)
	body, err := json.Marshal(resetMarker{Magic: resetMarkerMagic, Root: filepath.Clean(path), Nonce: nonceText})
	if err != nil {
		return err
	}
	body = append(body, '\n')
	temporaryName := ".write-reset-" + nonceText
	temporary, err := root.OpenFile(temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer root.Remove(temporaryName)
	if _, err := temporary.Write(body); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := root.Rename(temporaryName, resetMarkerName); err != nil {
		return err
	}
	return syncStateRoot(root)
}

func resetStateLocked(root *os.Root) error {
	entries, err := resetStateEntries(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == ".lock" || entry.Name() == resetMarkerName {
			continue
		}
		if err := root.RemoveAll(entry.Name()); err != nil {
			return err
		}
	}
	if err := syncStateRoot(root); err != nil {
		return err
	}
	if err := root.Remove(resetMarkerName); err != nil {
		return err
	}
	return syncStateRoot(root)
}

func resetStateEntries(root *os.Root) ([]os.DirEntry, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Name() == ".lock" || entry.Name() == resetMarkerName {
			continue
		}
		if !resettableStateEntry(entry.Name()) {
			return nil, fmt.Errorf("connectorhost: state reset found unexpected entry %q", entry.Name())
		}
	}
	return entries, nil
}

func requireRootAtPath(root *os.Root, path string) error {
	bound, err := root.Lstat(".")
	if err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("connectorhost: inspect state directory identity: %w", err)
	}
	if !os.SameFile(bound, current) {
		return errors.New("connectorhost: state directory changed while being opened")
	}
	return nil
}

func syncStateRoot(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func resettableStateEntry(name string) bool {
	switch name {
	case "host.json", "connectors", "outbox", "management", "logs", "control.json":
		return true
	default:
		return strings.HasPrefix(name, ".upload-") || strings.HasPrefix(name, ".write-")
	}
}

func (s *Store) load() error {
	body, err := os.ReadFile(filepath.Join(s.root, "host.json"))
	if errors.Is(err, os.ErrNotExist) {
		s.state = persistedState{Version: stateVersion, AccessMode: AccessFull, Connectors: make(map[string]*ConnectorRecord), PendingInventoryMutations: make(map[string]protocol.HostConnectorInventoryMutationRequest)}
		return s.saveLocked()
	}
	if err != nil {
		return err
	}
	if err := strictJSON(body, &s.state); err != nil {
		return fmt.Errorf("connectorhost: decode state: %w", err)
	}
	migrated := false
	if s.state.Version == 1 && s.state.Connectors != nil {
		for _, record := range s.state.Connectors {
			if record != nil {
				record.InventoryAcknowledged = true
			}
		}
		s.state.Version = 2
		s.state.PendingInventoryMutations = make(map[string]protocol.HostConnectorInventoryMutationRequest)
		migrated = true
	}
	if s.state.Version == 2 {
		if s.state.AccessMode == "update_only" {
			s.state.AccessMode = AccessUpdates
		}
		s.state.Version = 3
		migrated = true
	}
	if s.state.Version == 3 {
		if err := s.migrateActivationState(); err != nil {
			return err
		}
		migrated = true
	}
	if s.state.Version != stateVersion || s.state.Connectors == nil {
		return errors.New("connectorhost: unsupported or invalid state")
	}
	if s.state.PendingInventoryMutations == nil {
		s.state.PendingInventoryMutations = make(map[string]protocol.HostConnectorInventoryMutationRequest)
	}
	if len(s.state.PendingInventoryMutations) > protocol.MaxHostedConnectors {
		return errors.New("connectorhost: pending inventory mutation limit exceeded")
	}
	if _, err := ParseAccessMode(string(s.state.AccessMode)); err != nil {
		return err
	}
	if len(s.state.Executions) > 2*protocol.MaxHostedConnectors {
		return errors.New("connectorhost: native execution evidence limit exceeded")
	}
	if len(s.state.Inspections) > protocol.MaxHostedConnectors {
		return errors.New("connectorhost: inspection evidence limit exceeded")
	}
	for id, inspection := range s.state.Inspections {
		if validateInstallationID(id) != nil || validateInventoryInstallationID(inspection.OperationID) != nil || protocol.ValidateArtifactDigest(inspection.Digest) != nil || inspection.StartedAt.IsZero() || len(inspection.Error) > protocol.MaxHostedStatusErrorBytes {
			return errors.New("connectorhost: invalid native inspection evidence")
		}
	}
	for key, execution := range s.state.Executions {
		if key != executionKey(execution.InstallationID, execution.Purpose) {
			return errors.New("connectorhost: native execution evidence key mismatch")
		}
		if err := validateExecutionRecord(execution); err != nil {
			return err
		}
	}
	if len(s.state.ActivationReceipts) > protocol.MaxHostedConnectors {
		return errors.New("connectorhost: retained activation receipt limit exceeded")
	}
	for key, receipt := range s.state.ActivationReceipts {
		if key != receipt.JobID || receipt.JobID == "" || receipt.AttemptToken == "" || receipt.InventoryRevision == 0 || receipt.ConnectorBefore != nil || receipt.ConnectorExisted || (receipt.Kind != protocol.HostWorkConnectorInstall && receipt.Kind != protocol.HostWorkConnectorUpdate && receipt.Kind != protocol.HostWorkConnectorRollback) || (receipt.Status != "success" && receipt.Status != "error" && receipt.Status != "canceled" && receipt.Status != "timeout") || len(receipt.Error) > protocol.MaxHostedStatusErrorBytes {
			return errors.New("connectorhost: invalid retained activation receipt")
		}
	}
	for id, record := range s.state.Connectors {
		if record == nil || id != record.InstallationID {
			return errors.New("connectorhost: connector state key does not match its installation ID")
		}
		if err := validateConnectorRecord(*record); err != nil {
			return err
		}
		if record.ObservationPending {
			pending, exists := s.state.PendingInventoryMutations[id]
			if !held(*record) || !exists || pending.Kind != protocol.HostConnectorMutationUpsert {
				return errors.New("connectorhost: deferred cleanup observation requires an exact pending upsert and a hold")
			}
		}
	}
	for id, mutation := range s.state.PendingInventoryMutations {
		if id != mutation.InstallationID || mutation.Revision > s.state.MutationRevision {
			return errors.New("connectorhost: invalid pending inventory mutation identity or revision")
		}
		if err := protocol.ValidateHostConnectorInventoryMutationRequest(mutation); err != nil {
			return fmt.Errorf("connectorhost: invalid pending inventory mutation: %w", err)
		}
		_, exists := s.state.Connectors[id]
		if (mutation.Kind == protocol.HostConnectorMutationUpsert) != exists {
			return errors.New("connectorhost: pending inventory mutation does not match connector state")
		}
		expected := protocol.HostConnectorInventoryMutationRequest{}
		if exists {
			expected = inventoryUpsertMutation(*s.state.Connectors[id], mutation.Revision)
			expected.ManagementAttempt = mutation.ManagementAttempt
			if s.state.Connectors[id].ObservationPending {
				if !held(*s.state.Connectors[id]) {
					return errors.New("connectorhost: deferred observation requires a recovery hold")
				}
				expected.Activation = mutation.Activation
			}
		}
		if exists && s.state.Connectors[id].Activation != nil && s.state.Connectors[id].Activation.Observation.Phase == "activating" {
			return errors.New("connectorhost: activating record cannot carry settled inventory")
		}
		if exists && !inventoryMutationsEqual(mutation, expected) {
			return errors.New("connectorhost: pending inventory upsert does not match connector state")
		}
	}
	if err := validateSingletonContracts(s.state.Connectors); err != nil {
		return err
	}
	if migrated {
		return s.saveLocked()
	}
	return nil
}

func (s *Store) Close() error { return s.lock.Close() }
func (s *Store) Root() string { return s.root }

func (s *Store) AccessMode() AccessMode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.AccessMode
}

func (s *Store) SetAccessMode(mode AccessMode) error {
	if _, err := ParseAccessMode(string(mode)); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.state
	candidate.AccessMode = mode
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	return nil
}

func (s *Store) Credentials() (string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.AirlockURL, s.state.Credential
}

func (s *Store) SetCredentials(baseURL, credential, hostID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.state
	candidate.AirlockURL, candidate.Credential, candidate.HostID = baseURL, credential, hostID
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	return nil
}

func (s *Store) SetEnrollment(baseURL, credential, hostID string, mode AccessMode) error {
	if _, err := ParseAccessMode(string(mode)); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.state
	candidate.AirlockURL, candidate.Credential, candidate.HostID = baseURL, credential, hostID
	candidate.AccessMode = mode
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	return nil
}

func (s *Store) HostID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.HostID
}

func (s *Store) Connector(id string) (ConnectorRecord, bool) {
	if validateInstallationID(id) != nil {
		return ConnectorRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.state.Connectors[id]
	if !ok {
		return ConnectorRecord{}, false
	}
	return cloneRecord(*record), true
}

func (s *Store) Connectors() []ConnectorRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]ConnectorRecord, 0, len(s.state.Connectors))
	for _, record := range s.state.Connectors {
		result = append(result, cloneRecord(*record))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].InstallationID < result[j].InstallationID })
	return result
}

func (s *Store) PutConnector(record ConnectorRecord) error {
	if err := validateConnectorRecord(record); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.state
	candidate.Connectors = cloneConnectors(s.state.Connectors)
	copy := cloneRecord(record)
	candidate.Connectors[record.InstallationID] = &copy
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	return nil
}

func (s *Store) PutRemoteConnector(record ConnectorRecord) error {
	record.InventoryAcknowledged = true
	if err := validateConnectorRecord(record); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.state
	candidate.Connectors = cloneConnectors(s.state.Connectors)
	candidate.PendingInventoryMutations = cloneInventoryMutations(s.state.PendingInventoryMutations)
	copy := cloneRecord(record)
	candidate.Connectors[record.InstallationID] = &copy
	delete(candidate.PendingInventoryMutations, record.InstallationID)
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	return nil
}

func (s *Store) PutLocalConnector(record ConnectorRecord) error {
	return s.putInventoryConnector(record, nil)
}

// PutRemoteTransition atomically persists activation and its completion-fenced inventory.
func (s *Store) PutRemoteTransition(record ConnectorRecord, attempt protocol.ActiveAttempt) error {
	return s.putInventoryConnector(record, &attempt)
}

func (s *Store) putInventoryConnector(record ConnectorRecord, attempt *protocol.ActiveAttempt) error {
	record = cloneRecord(record)
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, exists := s.state.Connectors[record.InstallationID]; exists {
		record.InventoryAcknowledged = current.InventoryAcknowledged
		record.AcknowledgedRevision = current.AcknowledgedRevision
		if record.PreviousManifest != nil && current.ActiveDigest == record.PreviousDigest && manifestsEqual(current.Manifest, *record.PreviousManifest) {
			record.PreviousStorageOrigins = append([]string(nil), current.StorageOrigins...)
		}
	}
	if _, pending := s.state.PendingInventoryMutations[record.InstallationID]; !pending && len(s.state.PendingInventoryMutations) >= protocol.MaxHostedConnectors {
		return errors.New("connectorhost: pending inventory mutation limit reached")
	}
	revision, err := nextMutationRevision(s.state.MutationRevision)
	if err != nil {
		return err
	}
	if record.Activation != nil && record.Activation.Receipt != nil {
		record.Activation.Receipt.InventoryRevision = revision
	}
	if err := validateConnectorRecord(record); err != nil {
		return err
	}
	mutation := inventoryUpsertMutation(record, revision)
	mutation.ManagementAttempt = attempt
	if attempt != nil {
		record.InventoryAcknowledged = false
	}
	if err := protocol.ValidateHostConnectorInventoryMutationRequest(mutation); err != nil {
		return err
	}
	candidate := s.state
	candidate.MutationRevision = revision
	candidate.Connectors = cloneConnectors(s.state.Connectors)
	candidate.PendingInventoryMutations = cloneInventoryMutations(s.state.PendingInventoryMutations)
	copy := cloneRecord(record)
	candidate.Connectors[record.InstallationID] = &copy
	candidate.PendingInventoryMutations[record.InstallationID] = mutation
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	return nil
}

func (s *Store) RemoveConnector(id string) error {
	if err := validateInstallationID(id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Connectors[id]; !exists {
		return fmt.Errorf("connectorhost: connector %q is not installed", id)
	}
	candidate := s.state
	paths, err := s.removeNativeEvidence(&candidate, id)
	if err != nil {
		return err
	}
	if err := archiveActivationReceipt(&candidate, s.state.Connectors[id]); err != nil {
		return err
	}
	candidate.Connectors = cloneConnectors(s.state.Connectors)
	delete(candidate.Connectors, id)
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Store) RemoveRemoteConnector(id string) error {
	if err := validateInstallationID(id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Connectors[id]; !exists {
		return fmt.Errorf("connectorhost: connector %q is not installed", id)
	}
	candidate := s.state
	paths, err := s.removeNativeEvidence(&candidate, id)
	if err != nil {
		return err
	}
	if err := archiveActivationReceipt(&candidate, s.state.Connectors[id]); err != nil {
		return err
	}
	candidate.Connectors = cloneConnectors(s.state.Connectors)
	candidate.PendingInventoryMutations = cloneInventoryMutations(s.state.PendingInventoryMutations)
	delete(candidate.Connectors, id)
	delete(candidate.PendingInventoryMutations, id)
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Store) RemoveLocalConnector(id string) error {
	if err := validateInstallationID(id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Connectors[id]; !exists {
		return fmt.Errorf("connectorhost: connector %q is not installed", id)
	}
	if _, pending := s.state.PendingInventoryMutations[id]; !pending && len(s.state.PendingInventoryMutations) >= protocol.MaxHostedConnectors {
		return errors.New("connectorhost: pending inventory mutation limit reached")
	}
	revision, err := nextMutationRevision(s.state.MutationRevision)
	if err != nil {
		return err
	}
	mutation := protocol.HostConnectorInventoryMutationRequest{InstallationID: id, Revision: revision, Kind: protocol.HostConnectorMutationRemove}
	if err := protocol.ValidateHostConnectorInventoryMutationRequest(mutation); err != nil {
		return err
	}
	candidate := s.state
	paths, err := s.removeNativeEvidence(&candidate, id)
	if err != nil {
		return err
	}
	if err := archiveActivationReceipt(&candidate, s.state.Connectors[id]); err != nil {
		return err
	}
	candidate.MutationRevision = revision
	candidate.Connectors = cloneConnectors(s.state.Connectors)
	candidate.PendingInventoryMutations = cloneInventoryMutations(s.state.PendingInventoryMutations)
	delete(candidate.Connectors, id)
	candidate.PendingInventoryMutations[id] = mutation
	if err := s.saveStateLocked(candidate); err != nil {
		return err
	}
	s.state = candidate
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Store) CanEnqueueInventoryMutation(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, pending := s.state.PendingInventoryMutations[id]
	return pending || len(s.state.PendingInventoryMutations) < protocol.MaxHostedConnectors
}

// removeUninstalledEvidence removes only a known staged installation. It never
// creates an installed manifest to represent an unsuccessful inspection.
func (s *Store) removeUninstalledEvidence(id string, local bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Connectors[id] != nil {
		return false, errors.New("connectorhost: staged removal conflicts with an installed connector")
	}
	_, inspected := s.state.Inspections[id]
	_, inspectedExecution := s.state.Executions[executionKey(id, "inspection")]
	_, runtimeExecution := s.state.Executions[executionKey(id, "runtime")]
	if !inspected && !inspectedExecution && !runtimeExecution {
		return false, nil
	}
	candidate := s.state
	paths, err := s.removeNativeEvidence(&candidate, id)
	if err != nil {
		return false, err
	}
	if local {
		if pending, exists := candidate.PendingInventoryMutations[id]; !exists || pending.Kind != protocol.HostConnectorMutationRemove {
			if !exists && len(candidate.PendingInventoryMutations) >= protocol.MaxHostedConnectors {
				return false, errors.New("connectorhost: pending inventory mutation limit reached")
			}
			revision, err := nextMutationRevision(candidate.MutationRevision)
			if err != nil {
				return false, err
			}
			mutation := protocol.HostConnectorInventoryMutationRequest{InstallationID: id, Revision: revision, Kind: protocol.HostConnectorMutationRemove}
			if err := protocol.ValidateHostConnectorInventoryMutationRequest(mutation); err != nil {
				return false, err
			}
			candidate.MutationRevision = revision
			candidate.PendingInventoryMutations = cloneInventoryMutations(candidate.PendingInventoryMutations)
			candidate.PendingInventoryMutations[id] = mutation
		}
	}
	if err := s.saveStateLocked(candidate); err != nil {
		return false, err
	}
	s.state = candidate
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
	}
	return true, nil
}

func (s *Store) PendingInventoryMutations() []protocol.HostConnectorInventoryMutationRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]protocol.HostConnectorInventoryMutationRequest, 0, len(s.state.PendingInventoryMutations))
	for _, mutation := range s.state.PendingInventoryMutations {
		result = append(result, cloneInventoryMutation(mutation))
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Revision == result[j].Revision {
			return result[i].InstallationID < result[j].InstallationID
		}
		return result[i].Revision < result[j].Revision
	})
	return result
}

func (s *Store) AcknowledgeInventoryMutation(request protocol.HostConnectorInventoryMutationRequest, response protocol.HostConnectorInventoryMutationResponse) (ConnectorRecord, bool, error) {
	if err := protocol.ValidateHostConnectorInventoryMutationResponse(response); err != nil {
		return ConnectorRecord{}, false, err
	}
	if response.InstallationID != request.InstallationID || response.AcknowledgedRevision != request.Revision {
		return ConnectorRecord{}, false, errors.New("connectorhost: inventory mutation response does not match its request")
	}
	if request.Kind == protocol.HostConnectorMutationRemove && len(response.StorageOrigins) != 0 {
		return ConnectorRecord{}, false, errors.New("connectorhost: inventory removal acknowledgement includes storage origins")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, exists := s.state.PendingInventoryMutations[request.InstallationID]
	if !exists || pending.Revision != request.Revision {
		return ConnectorRecord{}, false, nil
	}
	if !inventoryMutationsEqual(pending, request) {
		return ConnectorRecord{}, false, errors.New("connectorhost: pending inventory mutation changed without a new revision")
	}
	candidate := s.state
	candidate.PendingInventoryMutations = cloneInventoryMutations(s.state.PendingInventoryMutations)
	delete(candidate.PendingInventoryMutations, request.InstallationID)
	var acknowledged ConnectorRecord
	if request.Kind == protocol.HostConnectorMutationUpsert {
		record, found := s.state.Connectors[request.InstallationID]
		if !found {
			return ConnectorRecord{}, false, errors.New("connectorhost: acknowledged inventory upsert has no live connector")
		}
		candidate.Connectors = cloneConnectors(s.state.Connectors)
		acknowledged = cloneRecord(*record)
		acknowledged.InventoryAcknowledged = true
		acknowledged.AcknowledgedRevision = request.Revision
		acknowledged.StorageOrigins = append([]string(nil), response.StorageOrigins...)
		if acknowledged.ObservationPending {
			revision, err := nextMutationRevision(candidate.MutationRevision)
			if err != nil {
				return ConnectorRecord{}, false, err
			}
			acknowledged.ObservationPending, acknowledged.InventoryAcknowledged = false, false
			candidate.MutationRevision = revision
			candidate.PendingInventoryMutations[request.InstallationID] = inventoryUpsertMutation(acknowledged, revision)
		}
		candidate.Connectors[request.InstallationID] = &acknowledged
	}
	if err := s.saveStateLocked(candidate); err != nil {
		return ConnectorRecord{}, false, err
	}
	s.state = candidate
	return cloneRecord(acknowledged), true, nil
}

func (s *Store) Executable(record ConnectorRecord) string {
	return filepath.Join(s.root, "connectors", record.InstallationID, "artifacts", record.ActiveDigest, record.Filename)
}

func (s *Store) ChildStateDirectory(id string) string {
	return filepath.Join(s.root, "connectors", id, "state")
}

func (s *Store) saveLocked() error {
	return s.saveStateLocked(s.state)
}

func (s *Store) saveStateLocked(state persistedState) error {
	for id, mutation := range s.state.PendingInventoryMutations {
		if mutation.Kind == protocol.HostConnectorMutationRemove && state.Connectors[id] != nil {
			return fmt.Errorf("connectorhost: installation %q has a pending removal acknowledgement; install with a new installation ID", id)
		}
	}
	if err := validateSingletonContracts(state.Connectors); err != nil {
		return err
	}
	body, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	return atomicWrite(filepath.Join(s.root, "host.json"), body, 0o600)
}

func validateSingletonContracts(records map[string]*ConnectorRecord) error {
	contracts := make(map[string]string, len(records))
	for id, record := range records {
		contract := record.Manifest.Interface.ContractID
		if contract == "" {
			continue
		}
		if existing, exists := contracts[contract]; exists {
			return fmt.Errorf("connectorhost: contract %q has duplicate installations %q and %q; stop and remove duplicates before starting the host, or update the existing installation", contract, existing, id)
		}
		contracts[contract] = id
	}
	return nil
}

func (s *Store) admitConnector(record ConnectorRecord) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if mutation, pending := s.state.PendingInventoryMutations[record.InstallationID]; pending && mutation.Kind == protocol.HostConnectorMutationRemove {
		return fmt.Errorf("connectorhost: installation %q has a pending removal acknowledgement; install with a new installation ID", record.InstallationID)
	}
	if current, exists := s.state.Connectors[record.InstallationID]; exists && current.Manifest.Interface.ContractID != record.Manifest.Interface.ContractID {
		return errors.New("connectorhost: an installation's contract ID cannot change; remove it before installing another contract")
	}
	candidate := cloneConnectors(s.state.Connectors)
	candidate[record.InstallationID] = &record
	return validateSingletonContracts(candidate)
}

func cloneConnectors(connectors map[string]*ConnectorRecord) map[string]*ConnectorRecord {
	cloned := make(map[string]*ConnectorRecord, len(connectors))
	for id, record := range connectors {
		cloned[id] = record
	}
	return cloned
}

func cloneInventoryMutations(mutations map[string]protocol.HostConnectorInventoryMutationRequest) map[string]protocol.HostConnectorInventoryMutationRequest {
	cloned := make(map[string]protocol.HostConnectorInventoryMutationRequest, len(mutations))
	for id, mutation := range mutations {
		cloned[id] = mutation
	}
	return cloned
}

func cloneInventoryMutation(mutation protocol.HostConnectorInventoryMutationRequest) protocol.HostConnectorInventoryMutationRequest {
	body, err := json.Marshal(mutation)
	if err != nil {
		panic("connectorhost: clone validated inventory mutation: " + err.Error())
	}
	var copy protocol.HostConnectorInventoryMutationRequest
	if err := json.Unmarshal(body, &copy); err != nil {
		panic("connectorhost: clone validated inventory mutation: " + err.Error())
	}
	return copy
}

func inventoryMutationsEqual(left, right protocol.HostConnectorInventoryMutationRequest) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON)
}

func inventoryUpsertMutation(record ConnectorRecord, revision uint64) protocol.HostConnectorInventoryMutationRequest {
	active := &protocol.ObservedConnectorArtifact{Manifest: record.Manifest, MeasuredDigest: record.ActiveDigest}
	mutation := protocol.HostConnectorInventoryMutationRequest{InstallationID: record.InstallationID, Revision: revision, Kind: protocol.HostConnectorMutationUpsert, DisplayName: record.DisplayName, Active: active}
	if record.Activation != nil {
		observation := record.Activation.Observation
		mutation.Activation = &observation
	}
	if record.PreviousManifest != nil {
		mutation.Rollback = &protocol.ObservedConnectorArtifact{Manifest: *record.PreviousManifest, MeasuredDigest: record.PreviousDigest}
	}
	return cloneInventoryMutation(mutation)
}

func nextMutationRevision(current uint64) (uint64, error) {
	if current == ^uint64(0) {
		return 0, errors.New("connectorhost: inventory mutation revision exhausted")
	}
	return current + 1, nil
}

func cloneRecord(record ConnectorRecord) ConnectorRecord {
	body, err := json.Marshal(record)
	if err != nil {
		panic("connectorhost: clone validated connector record: " + err.Error())
	}
	var copy ConnectorRecord
	if err := json.Unmarshal(body, &copy); err != nil {
		panic("connectorhost: clone validated connector record: " + err.Error())
	}
	return copy
}

func validateInstallationID(id string) error {
	if !installationIDPattern.MatchString(id) || id == "." || id == ".." {
		return errors.New("connectorhost: installation ID must be a path-safe identifier")
	}
	return nil
}

func validateInventoryInstallationID(id string) error {
	mutation := protocol.HostConnectorInventoryMutationRequest{InstallationID: id, Revision: 1, Kind: protocol.HostConnectorMutationRemove}
	return protocol.ValidateHostConnectorInventoryMutationRequest(mutation)
}

func validateConnectorRecord(record ConnectorRecord) error {
	if err := validateActivationRecord(record); err != nil {
		return err
	}
	if err := validateInstallationID(record.InstallationID); err != nil {
		return err
	}
	if err := validateDisplayName(record.DisplayName); err != nil {
		return err
	}
	if strings.TrimSpace(record.DisplayName) == "" {
		return errors.New("connectorhost: connector display name is required")
	}
	if err := validateArtifactFilename(record.Filename); err != nil {
		return err
	}
	if err := protocol.ValidateArtifactDigest(record.ActiveDigest); err != nil {
		return err
	}
	if len(record.Settings) == 0 || len(record.Settings) > protocol.MaxJobPayloadBytes || !json.Valid(record.Settings) {
		return errors.New("connectorhost: connector settings must be bounded valid JSON")
	}
	if err := validateHostStorageOrigins(record.StorageOrigins); err != nil {
		return err
	}
	if err := validateHostStorageOrigins(record.PreviousStorageOrigins); err != nil {
		return err
	}
	if err := protocol.ValidateStoredManifest(record.Manifest); err != nil {
		return err
	}
	if record.Manifest.ArtifactDigest != record.ActiveDigest {
		return errors.New("connectorhost: connector manifest and active digest differ")
	}
	if record.PreviousDigest == "" {
		if record.PreviousFilename != "" || record.PreviousManifest != nil || len(record.PreviousSettings) != 0 || len(record.PreviousStorageOrigins) != 0 {
			return errors.New("connectorhost: incomplete connector rollback slot")
		}
		return nil
	}
	if err := protocol.ValidateArtifactDigest(record.PreviousDigest); err != nil {
		return err
	}
	if validateArtifactFilename(record.PreviousFilename) != nil || record.PreviousManifest == nil || len(record.PreviousSettings) == 0 || len(record.PreviousSettings) > protocol.MaxJobPayloadBytes || !json.Valid(record.PreviousSettings) {
		return errors.New("connectorhost: incomplete connector rollback slot")
	}
	if err := protocol.ValidateStoredManifest(*record.PreviousManifest); err != nil {
		return err
	}
	if record.PreviousManifest.ArtifactDigest != record.PreviousDigest {
		return errors.New("connectorhost: rollback manifest and digest differ")
	}
	return nil
}

func validateHostStorageOrigins(origins []string) error {
	return protocol.ValidateHostConnectorInventoryMutationResponse(protocol.HostConnectorInventoryMutationResponse{
		InstallationID:       "00000000-0000-4000-8000-000000000001",
		AcknowledgedRevision: 1,
		StorageOrigins:       origins,
	})
}

func validateDisplayName(name string) error {
	if len(name) > protocol.MaxHostDisplayNameBytes || !utf8.ValidString(name) {
		return errors.New("connectorhost: connector display name must be valid UTF-8 within the size limit")
	}
	for _, character := range name {
		if unicode.IsControl(character) {
			return errors.New("connectorhost: connector display name must not contain control characters")
		}
	}
	return nil
}
