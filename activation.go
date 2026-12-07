package connectorhost

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

var ErrRecoveryRequired = errors.New("connectorhost: activation requires explicit developer recovery; inspect diagnostics, repair, then select start or a new build")
var ErrActivationPersistence = errors.New("connectorhost: activation persistence is uncertain; stop the host and inspect durable state")
var ErrProcessCleanupUncertain = errors.New("connectorhost: process-tree termination is unconfirmed")
var errActivationInterrupted = errors.New("connectorhost: activation interrupted; inspect native effects and process cleanup before explicit recovery")

// ActivationRecord retains one bounded transition and its authoritative receipt.
// Before never contains another ActivationRecord or settings from a remote URL.
type ActivationRecord struct {
	Observation         protocol.ActivationObservation     `json:"observation"`
	Before              *ConnectorRecord                   `json:"before,omitempty"`
	Attempt             *protocol.ActiveAttempt            `json:"attempt,omitempty"`
	Receipt             *protocol.HostManagementCompletion `json:"receipt,omitempty"`
	ReceiptAcknowledged bool                               `json:"receiptAcknowledged,omitempty"`
	Log                 string                             `json:"log"`
}

type ArtifactInspection struct {
	OperationID string    `json:"operationId"`
	Digest      string    `json:"digest"`
	StartedAt   time.Time `json:"startedAt"`
	Error       string    `json:"error,omitempty"`
}

func cloneInspections(source map[string]ArtifactInspection) map[string]ArtifactInspection {
	result := make(map[string]ArtifactInspection, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func held(record ConnectorRecord) bool {
	return record.Activation != nil && record.Activation.Observation.RecoveryRequired
}

func validateActivationRecord(record ConnectorRecord) error {
	activation := record.Activation
	if activation == nil {
		return nil
	}
	if err := protocol.ValidateActivationObservation(activation.Observation, record.ActiveDigest); err != nil {
		return err
	}
	if activation.Before != nil {
		if activation.Before.Activation != nil || activation.Before.InstallationID != record.InstallationID {
			return errors.New("connectorhost: activation before-image must be bounded and installation-scoped")
		}
		if err := validateConnectorRecord(*activation.Before); err != nil {
			return err
		}
	}
	if activation.Log != filepath.Join("logs", record.InstallationID+".log") {
		return errors.New("connectorhost: invalid activation diagnostic reference")
	}
	if activation.Attempt != nil && activation.Receipt == nil && activation.Observation.Phase != "activating" {
		return errors.New("connectorhost: remote activation requires an exact terminal receipt")
	}
	if activation.Receipt != nil {
		receipt := activation.Receipt
		if activation.Attempt == nil || receipt.JobID != activation.Attempt.JobID || receipt.AttemptToken != activation.Attempt.AttemptToken || receipt.InventoryRevision == 0 || activation.Observation.Phase == "activating" || (receipt.Status == "success") != (activation.Observation.Phase == "succeeded") {
			return errors.New("connectorhost: activation receipt conflicts with its transition")
		}
	}
	return nil
}

func (s *Store) recordInspection(id, digest string) error {
	operationID, err := NewInstallationID()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.state
	candidate.Inspections = make(map[string]ArtifactInspection, len(s.state.Inspections)+1)
	for key, value := range s.state.Inspections {
		candidate.Inspections[key] = value
	}
	if _, exists := candidate.Inspections[id]; !exists && len(candidate.Inspections) >= protocol.MaxHostedConnectors {
		return errors.New("connectorhost: inspection evidence limit reached; remove an installation before inspecting another")
	}
	candidate.Inspections[id] = ArtifactInspection{OperationID: operationID, Digest: digest, StartedAt: time.Now().UTC()}
	if err := s.saveStateLocked(candidate); err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	s.state = candidate
	return nil
}

func (s *Store) recordInspectionFailure(id string, cause error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inspection, exists := s.state.Inspections[id]
	if !exists {
		return errors.New("connectorhost: inspection failure has no durable intent")
	}
	inspection.Error = boundedActivationError(cause)
	candidate := s.state
	candidate.Inspections = make(map[string]ArtifactInspection, len(s.state.Inspections))
	for key, value := range s.state.Inspections {
		candidate.Inspections[key] = value
	}
	candidate.Inspections[id] = inspection
	if err := s.saveStateLocked(candidate); err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	s.state = candidate
	return nil
}

func (s *Store) newActivation(record ConnectorRecord, kind string, attempt *protocol.ActiveAttempt) ConnectorRecord {
	copy := cloneRecord(record)
	copy.ObservationPending = false
	operationID, err := NewInstallationID()
	if err != nil {
		panic(err)
	}
	activation := &ActivationRecord{Observation: protocol.ActivationObservation{OperationID: operationID, Kind: kind, Phase: "activating", Stage: "stopping", SelectedDigest: copy.ActiveDigest, RecoveryRequired: true, OldProcess: "unknown", CandidateProcess: "stopped", StartedAt: time.Now().UTC()}, Attempt: attempt, Log: filepath.Join("logs", record.InstallationID+".log")}
	activation.Observation.BestEffortCleanup = guardCleanupMethod() == "best-effort"
	s.mu.RLock()
	inspection, inspected := s.state.Inspections[record.InstallationID]
	for _, execution := range s.state.Executions {
		if execution.InstallationID == record.InstallationID && execution.Armed && execution.CleanupMethod == "best-effort" {
			activation.Observation.BestEffortCleanup = true
		}
	}
	s.mu.RUnlock()
	if (kind == "install" || kind == "update") && inspected && inspection.Digest == record.ActiveDigest {
		activation.Observation.OperationID, activation.Observation.StartedAt = inspection.OperationID, inspection.StartedAt
	}
	if before, exists := s.Connector(record.InstallationID); exists {
		copy.UncontainedBootID = before.UncontainedBootID
		if before.Activation != nil {
			activation.Observation.LastReadyDigest = before.Activation.Observation.LastReadyDigest
			// A stronger new guard cannot prove that older escaped descendants
			// are absent. Preserve the qualifier across explicit supersession.
			activation.Observation.BestEffortCleanup = activation.Observation.BestEffortCleanup || before.Activation.Observation.BestEffortCleanup
		}
		before.Activation = nil
		activation.Before = &before
	} else {
		activation.Observation.OldProcess = "stopped"
	}
	copy.Activation = activation
	return copy
}

func (s *Store) beginActivation(record ConnectorRecord) error {
	if record.Activation == nil || record.Activation.Observation.Phase != "activating" {
		return errors.New("connectorhost: durable activation intent is required")
	}
	if err := validateConnectorRecord(record); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.state
	if err := archiveActivationReceipt(&candidate, s.state.Connectors[record.InstallationID]); err != nil {
		return err
	}
	candidate.Connectors = cloneConnectors(s.state.Connectors)
	candidate.PendingInventoryMutations = cloneInventoryMutations(s.state.PendingInventoryMutations)
	copy := cloneRecord(record)
	copy.InventoryAcknowledged = false
	candidate.Connectors[record.InstallationID] = &copy
	delete(candidate.PendingInventoryMutations, record.InstallationID)
	if err := s.saveStateLocked(candidate); err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	s.state = candidate
	return nil
}

func (s *Store) settleActivation(record ConnectorRecord, cause error) error {
	activation := record.Activation
	activation.Observation.Phase = "succeeded"
	activation.Observation.SettledAt = time.Now().UTC()
	activation.Observation.RecoveryRequired = cause != nil
	status := "success"
	if cause == nil {
		activation.Observation.Stage = "commit"
		activation.Observation.LastReadyDigest = record.ActiveDigest
		activation.Observation.CandidateProcess = "running"
	} else {
		activation.Observation.Phase = "failed"
		if errors.Is(cause, errActivationInterrupted) {
			activation.Observation.Phase = "interrupted"
		}
		activation.Observation.Error = boundedActivationError(cause)
		activation.Observation.CandidateProcess = "stopped"
		if errors.Is(cause, ErrProcessCleanupUncertain) {
			activation.Observation.CandidateProcess = "unknown"
			activation.Observation.Stage = "cleanup"
		}
		status = "error"
		if errors.Is(cause, context.Canceled) {
			status = "canceled"
		}
		if errors.Is(cause, context.DeadlineExceeded) {
			status = "timeout"
		}
	}
	if activation.Attempt != nil {
		activation.Receipt = &protocol.HostManagementCompletion{JobID: activation.Attempt.JobID, AttemptToken: activation.Attempt.AttemptToken, Status: status, Error: activation.Observation.Error}
	}
	if err := s.putInventoryConnector(record, activation.Attempt); err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	return nil
}

func boundedActivationError(err error) string {
	message := strings.ToValidUTF8(err.Error(), "\uFFFD")
	if len(message) > protocol.MaxHostedStatusErrorBytes {
		message = message[:protocol.MaxHostedStatusErrorBytes]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
	}
	return message
}

func (s *Store) recoverActivationIntents() error {
	for _, record := range s.Connectors() {
		if record.Activation == nil || record.Activation.Observation.Phase != "activating" {
			continue
		}
		activation := record.Activation
		activation.Observation.OldProcess, activation.Observation.CandidateProcess = "unknown", "unknown"
		cause := errors.Join(errActivationInterrupted, ErrProcessCleanupUncertain)
		if err := s.settleActivation(record, cause); err != nil {
			return err
		}
	}
	return nil
}

// Supervision uncertainty holds the installation without changing a committed
// remote outcome or overtaking its pending inventory. The latest local hold is
// queued atomically when that exact earlier observation is acknowledged.
func (s *Store) holdUnverifiedSupervision(id string, cause error) error {
	operation, err := NewInstallationID()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.state.Connectors[id]
	if current == nil || held(*current) {
		return nil
	}
	candidate := s.state
	if err := archiveActivationReceipt(&candidate, current); err != nil {
		return err
	}
	record := cloneRecord(*current)
	record.InventoryAcknowledged = false
	before := cloneRecord(record)
	before.Activation = nil
	lastReady := ""
	bestEffort := guardCleanupMethod() == "best-effort"
	if record.Activation != nil {
		lastReady = record.Activation.Observation.LastReadyDigest
		bestEffort = bestEffort || record.Activation.Observation.BestEffortCleanup
	}
	now := time.Now().UTC()
	record.Activation = &ActivationRecord{Before: &before, Log: filepath.Join("logs", id+".log"), Observation: protocol.ActivationObservation{OperationID: operation, Kind: "migration", Phase: "interrupted", Stage: "cleanup", SelectedDigest: record.ActiveDigest, LastReadyDigest: lastReady, RecoveryRequired: true, OldProcess: "unknown", CandidateProcess: "unknown", StartedAt: now, SettledAt: now, Error: boundedActivationError(cause), BestEffortCleanup: bestEffort}}
	if _, pending := candidate.PendingInventoryMutations[id]; pending {
		record.ObservationPending = true
	} else {
		revision, err := nextMutationRevision(candidate.MutationRevision)
		if err != nil {
			return err
		}
		candidate.MutationRevision = revision
		candidate.PendingInventoryMutations = cloneInventoryMutations(candidate.PendingInventoryMutations)
		candidate.PendingInventoryMutations[id] = inventoryUpsertMutation(record, revision)
	}
	if err := validateConnectorRecord(record); err != nil {
		return err
	}
	candidate.Connectors = cloneConnectors(candidate.Connectors)
	candidate.Connectors[id] = &record
	if err := s.saveStateLocked(candidate); err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	s.state = candidate
	return nil
}

func (s *Store) migrateActivationState() error {
	boot, err := guardBootID()
	if err != nil {
		return fmt.Errorf("connectorhost: establish migration cleanup boundary: %w", err)
	}
	for id, record := range s.state.Connectors {
		if record == nil {
			return errors.New("connectorhost: invalid connector during migration")
		}
		copy := s.newActivation(*record, "migration", nil)
		copy.UncontainedBootID = boot
		copy.Activation.Observation.Phase = "interrupted"
		copy.Activation.Observation.SettledAt = time.Now().UTC()
		copy.Activation.Observation.CandidateProcess = "unknown"
		copy.Activation.Observation.Error = "Cleanup identity unavailable; reboot after this checkpoint, then inspect and explicitly start the selected digest"
		s.state.Connectors[id] = &copy
	}
	// Unfinished journals are inspected before any supervisor can autostart children.
	outcomes, err := s.managementOutcomes()
	if err != nil {
		return err
	}
	for _, outcome := range outcomes {
		if outcome.Status != "running" {
			continue
		}
		if outcome.Kind == protocol.HostWorkShell {
			if outcome.ProcessID > 0 {
				s.state.UncontainedBootID = boot
			}
			continue
		}
		record := s.state.Connectors[outcome.ConnectorID]
		if record == nil {
			s.state.UncontainedBootID = boot
			continue
		}
		copy := s.newActivation(*record, "migration", nil)
		copy.Activation.Before = outcome.ConnectorBefore
		if copy.Activation.Before != nil {
			before := cloneRecord(*copy.Activation.Before)
			before.Activation = nil
			copy.Activation.Before = &before
		}
		copy.Activation.Observation.Phase = "interrupted"
		copy.Activation.Observation.SettledAt = time.Now().UTC()
		copy.Activation.Observation.CandidateProcess = "unknown"
		copy.Activation.Observation.Error = "interrupted management; candidate identity may be unavailable; explicit recovery required"
		s.state.Connectors[outcome.ConnectorID] = &copy
	}
	s.state.Version = stateVersion
	pending := make(map[string]protocol.HostConnectorInventoryMutationRequest)
	for id, mutation := range s.state.PendingInventoryMutations {
		if mutation.Kind == protocol.HostConnectorMutationRemove {
			pending[id] = mutation
		}
	}
	s.state.PendingInventoryMutations = pending
	for id, record := range s.state.Connectors {
		revision, err := nextMutationRevision(s.state.MutationRevision)
		if err != nil {
			return err
		}
		s.state.MutationRevision = revision
		record.InventoryAcknowledged, record.AcknowledgedRevision = false, 0
		s.state.PendingInventoryMutations[id] = inventoryUpsertMutation(*record, revision)
	}
	return nil
}
