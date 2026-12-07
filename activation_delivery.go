package connectorhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

func (h *Host) activate(ctx context.Context, record ConnectorRecord, kind string, attempt *protocol.ActiveAttempt) error {
	record = h.store.newActivation(record, kind, attempt)
	err := h.supervisor.Activate(ctx, record)
	if errors.Is(err, ErrActivationPersistence) {
		h.failActivationPersistence(err)
	}
	if err != nil {
		return fmt.Errorf("connectorhost: installation %s activation failed; retained bytes require explicit recovery: %w", record.InstallationID, err)
	}
	return nil
}

func (h *Host) failActivationPersistence(err error) {
	select {
	case h.outputFailure <- fmt.Errorf("%w: %w", ErrActivationPersistence, err):
	default:
	}
}

func (h *Host) checkBaseline(baseline protocol.InstalledConnectorBaseline, id string) error {
	if err := protocol.ValidateInstalledConnectorBaseline(baseline); err != nil {
		return err
	}
	if baseline.HostID != h.store.HostID() || baseline.InstallationID != id {
		return errors.New("connectorhost: installed baseline belongs to another host or installation")
	}
	record, exists := h.store.Connector(id)
	if !exists || record.AcknowledgedRevision == 0 || record.AcknowledgedRevision != baseline.InventoryRevision || record.ActiveDigest != baseline.Selected.MeasuredDigest || !manifestsEqual(record.Manifest, baseline.Selected.Manifest) {
		return errors.New("connectorhost: installed baseline changed; publish and acknowledge fresh inventory before another intentional request")
	}
	for _, mutation := range h.store.PendingInventoryMutations() {
		if mutation.InstallationID == id {
			return errors.New("connectorhost: baseline has an unacknowledged local transition")
		}
	}
	var observation *protocol.ActivationObservation
	if record.Activation != nil {
		value := record.Activation.Observation
		observation = &value
	}
	left, _ := json.Marshal(observation)
	right, _ := json.Marshal(baseline.Activation)
	if !settingsEqual(left, right) {
		return errors.New("connectorhost: baseline activation observation changed")
	}
	if err := verifyArtifactFile(h.store.Executable(record), record.ActiveDigest); err != nil {
		return fmt.Errorf("connectorhost: measured baseline bytes changed: %w", err)
	}
	return nil
}

func activationOutcome(record ConnectorRecord) managementOutcome {
	activation := record.Activation
	receipt := activation.Receipt
	kind := map[string]protocol.HostWorkKind{"install": protocol.HostWorkConnectorInstall, "update": protocol.HostWorkConnectorUpdate, "rollback": protocol.HostWorkConnectorRollback}[activation.Observation.Kind]
	return managementOutcome{JobID: receipt.JobID, AttemptToken: receipt.AttemptToken, Kind: kind, ConnectorID: record.InstallationID, Status: receipt.Status, Error: receipt.Error, Output: receipt.Output, InventoryRevision: receipt.InventoryRevision, ConnectorExisted: activation.Before != nil, ConnectorBefore: activation.Before}
}

func cloneActivationReceipts(source map[string]managementOutcome) map[string]managementOutcome {
	result := make(map[string]managementOutcome, len(source)+1)
	for key, value := range source {
		result[key] = value
	}
	return result
}

// Supersession releases inventory obligations, never the exact terminal outcome.
// Receipts remain authoritative until their own completion acknowledgment.
func archiveActivationReceipt(state *persistedState, record *ConnectorRecord) error {
	if record == nil || record.Activation == nil || record.Activation.Receipt == nil || record.Activation.ReceiptAcknowledged {
		return nil
	}
	outcome := activationOutcome(*record)
	if _, exists := state.ActivationReceipts[outcome.JobID]; !exists && len(state.ActivationReceipts) >= protocol.MaxHostedConnectors {
		return errors.New("connectorhost: retained receipt limit reached; reconcile outstanding management completions first")
	}
	state.ActivationReceipts = cloneActivationReceipts(state.ActivationReceipts)
	// Prior settings are recovery material of the live installation, not part of
	// the terminal completion's wire identity.
	outcome.ConnectorBefore = nil
	outcome.ConnectorExisted = false
	state.ActivationReceipts[outcome.JobID] = outcome
	return nil
}

func (h *Host) mirrorActivationReceipts() error {
	h.store.mu.RLock()
	archived := cloneActivationReceipts(h.store.state.ActivationReceipts)
	h.store.mu.RUnlock()
	for _, expected := range archived {
		if err := h.mirrorActivationReceipt(expected); err != nil {
			return err
		}
	}
	for _, record := range h.store.Connectors() {
		activation := record.Activation
		if activation == nil || activation.Receipt == nil || activation.ReceiptAcknowledged {
			continue
		}
		expected := activationOutcome(record)
		if err := h.mirrorActivationReceipt(expected); err != nil {
			return err
		}
	}
	return nil
}

func (h *Host) mirrorActivationReceipt(expected managementOutcome) error {
	current, found, err := h.store.loadManagementOutcome(expected.JobID)
	if err != nil {
		return err
	}
	if found && current.AttemptToken != expected.AttemptToken {
		return errors.New("connectorhost: authoritative activation receipt conflicts with its delivery journal attempt")
	}
	if found && current.Status != "running" {
		if current.Status != expected.Status || current.InventoryRevision != expected.InventoryRevision || current.Error != expected.Error || !settingsEqual(current.Output, expected.Output) {
			return errors.New("connectorhost: authoritative activation receipt conflicts with its terminal delivery journal")
		}
		return nil
	}
	if err := h.store.saveManagementOutcome(expected); err != nil {
		return err
	}
	return nil
}

func (h *Host) acknowledgeManagementOutcome(outcome managementOutcome) error {
	s := h.store
	s.mu.Lock()
	if receipt, exists := s.state.ActivationReceipts[outcome.JobID]; exists {
		if receipt.AttemptToken != outcome.AttemptToken || receipt.Status != outcome.Status || receipt.InventoryRevision != outcome.InventoryRevision || receipt.Error != outcome.Error || !settingsEqual(receipt.Output, outcome.Output) {
			s.mu.Unlock()
			return errors.New("connectorhost: acknowledgment conflicts with retained historical receipt")
		}
		candidate := s.state
		candidate.ActivationReceipts = cloneActivationReceipts(s.state.ActivationReceipts)
		delete(candidate.ActivationReceipts, outcome.JobID)
		if err := s.saveStateLocked(candidate); err != nil {
			s.mu.Unlock()
			return err
		}
		s.state = candidate
	}
	for id, current := range s.state.Connectors {
		activation := current.Activation
		if activation == nil || activation.Receipt == nil || activation.Receipt.JobID != outcome.JobID || activation.Receipt.AttemptToken != outcome.AttemptToken {
			continue
		}
		receipt := activation.Receipt
		if receipt.Status != outcome.Status || receipt.InventoryRevision != outcome.InventoryRevision || receipt.Error != outcome.Error || !settingsEqual(receipt.Output, outcome.Output) {
			s.mu.Unlock()
			return errors.New("connectorhost: acknowledgment conflicts with the authoritative receipt")
		}
		if !activation.ReceiptAcknowledged {
			candidate := s.state
			candidate.Connectors = cloneConnectors(s.state.Connectors)
			copy := cloneRecord(*current)
			copy.Activation.ReceiptAcknowledged = true
			candidate.Connectors[id] = &copy
			if err := s.saveStateLocked(candidate); err != nil {
				s.mu.Unlock()
				return err
			}
			s.state = candidate
		}
		break
	}
	s.mu.Unlock()
	return s.removeManagementOutcome(outcome)
}
