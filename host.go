package connectorhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

type Host struct {
	outputFailure      chan error
	outboxMu           sync.Mutex
	store              *Store
	installer          *ArtifactInstaller
	supervisor         *Supervisor
	clientMu           sync.RWMutex
	client             *ControlClient
	httpClient         *http.Client
	logger             *slog.Logger
	stateChanged       chan struct{}
	accessMu           sync.Mutex
	enrollmentMu       sync.Mutex
	credentialsReady   chan struct{}
	managementMu       sync.Mutex
	runningShell       *protocol.ActiveAttempt // guarded by managementMu
	activeManagementMu sync.RWMutex
	activeManagement   map[string]protocol.ActiveAttempt
	managementCancels  map[string]context.CancelFunc
}

func NewHost(store *Store, httpClient *http.Client, logger *slog.Logger) *Host {
	if store == nil || logger == nil {
		panic("connectorhost: store and logger are required")
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	host := &Host{store: store, httpClient: httpClient, logger: logger, credentialsReady: make(chan struct{}, 1), stateChanged: make(chan struct{}, 1), activeManagement: make(map[string]protocol.ActiveAttempt), managementCancels: make(map[string]context.CancelFunc), outputFailure: make(chan error, 1)}
	host.installer = NewArtifactInstaller(store, httpClient)
	host.supervisor = NewSupervisor(store, host)
	return host
}

func (h *Host) Serve(ctx context.Context) error {
	return h.ServeControl(ctx, DefaultControlPort)
}

func (h *Host) ServeControl(ctx context.Context, controlPort int) error {
	h.logger.Info("host service starting", "state_directory", h.store.Root(), "control_port", controlPort, "access_mode", h.store.AccessMode(), "version", Version)
	h.CleanupStaging()
	control, err := NewLocalControlServer(h, controlPort)
	if err != nil {
		return err
	}
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	controlResult := make(chan error, 1)
	go func() {
		controlResult <- control.Serve(serveCtx)
		cancel()
	}()
	remoteErr := h.serveRemote(serveCtx)
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	closeErr := control.Close(shutdownCtx)
	shutdownCancel()
	controlErr := <-controlResult
	if ctx.Err() != nil {
		remoteErr = nil
	}
	return errors.Join(remoteErr, controlErr, closeErr)
}

func (h *Host) serveRemote(ctx context.Context) error {
	ctx, stopHost := context.WithCancel(ctx)
	defer stopHost()
	baseURL, credential, err := h.waitForCredentials(ctx)
	if err != nil {
		return err
	}
	client, err := NewControlClient(baseURL, credential, h.httpClient)
	if err != nil {
		return err
	}
	h.clientMu.Lock()
	h.client = client
	h.clientMu.Unlock()
	h.logger.Info("control plane configured", "host_id", h.store.HostID())
	defer func() {
		stopHost()
		stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = h.supervisor.Close(stopCtx)
	}()
	h.managementMu.Lock()
	err = h.recoverInterruptedManagement(ctx)
	if err == nil {
		err = h.supervisor.StartAll(ctx)
	}
	h.managementMu.Unlock()
	if err != nil {
		return err
	}
	for {
		select {
		case err := <-h.outputFailure:
			return err
		default:
		}
		if ctx.Err() != nil {
			return nil
		}
		sessionCtx, cancel := context.WithCancel(ctx)
		err := client.Connect(sessionCtx)
		if err == nil {
			err = h.runSession(ctx, sessionCtx, client)
		}
		cancel()
		client.Close()
		if ctx.Err() != nil {
			return nil
		}
		h.logger.Warn("host session disconnected", "error", err)
		if sleepContext(ctx, time.Second) != nil {
			return nil
		}
	}
}

func (h *Host) runSession(hostCtx, sessionCtx context.Context, client *ControlClient) error {
	ctx, cancel := context.WithCancel(sessionCtx)
	defer cancel()
	mutationCtx, stop := context.WithTimeout(ctx, 10*time.Second)
	if err := h.flushInventoryMutations(mutationCtx, client); err != nil {
		h.logger.Warn("connector inventory delivery pending", "error", err)
	}
	stop()
	syncCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	response, err := client.Sync(syncCtx, h.syncRequest())
	stop()
	if err != nil {
		return err
	}
	if response.HostID != h.store.HostID() {
		baseURL, credential := h.store.Credentials()
		if err := h.store.SetCredentials(baseURL, credential, response.HostID); err != nil {
			return err
		}
	}
	result := make(chan error, 5)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	workers.Add(5)
	go func() {
		defer workers.Done()
		for {
			if err := h.flushConnectorOutcomes(ctx); err != nil {
				h.logger.Error("connector output delivery pending", "error", err)
			}
			if sleepContext(ctx, time.Second) != nil {
				return
			}
		}
	}()
	go func() {
		defer workers.Done()
		for {
			attempts, err := h.activeAttempts()
			if err != nil {
				result <- err
				return
			}
			work, err := client.Demand(ctx, max(0, protocol.MaxHostConnectorClaims-len(attempts)))
			if err != nil {
				result <- err
				return
			}
			if work != nil {
				h.handleWork(hostCtx, *work)
				if work.Kind == protocol.HostWorkConnectorCancel && sleepContext(ctx, 100*time.Millisecond) != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			attempts, err := h.activeAttempts()
			if err != nil {
				result <- err
				return
			}
			heartbeatCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			err = client.Heartbeat(heartbeatCtx, protocol.HostHeartbeat{AccessMode: h.store.AccessMode(), ActiveManagementAttempts: h.managementAttempts(), ActiveConnectorAttempts: attempts})
			stop()
			if err != nil {
				result <- err
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	go func() {
		defer workers.Done()
		for {
			h.recoverManagementOutcomes(ctx)
			h.flushManagementOutcomes(ctx)
			mutationCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			if err := h.flushInventoryMutations(mutationCtx, client); err != nil {
				h.logger.Warn("connector inventory delivery pending", "error", err)
			}
			stop()
			h.retryConnectorStartup(hostCtx)
			if sleepContext(ctx, 20*time.Second) != nil {
				return
			}
		}
	}()
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case <-h.stateChanged:
			}
			syncCtx, stop := context.WithTimeout(ctx, 15*time.Second)
			_, err := client.Sync(syncCtx, h.syncRequest())
			stop()
			if err != nil {
				result <- err
				return
			}
		}
	}()
	select {
	case err := <-result:
		return err
	case err := <-h.outputFailure:
		h.outputFailure <- err
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Host) SetAccessMode(mode AccessMode) error {
	h.accessMu.Lock()
	defer h.accessMu.Unlock()
	previous := h.store.AccessMode()
	if err := h.store.SetAccessMode(mode); err != nil {
		return err
	}
	if previous != mode {
		h.logger.Info("access mode changed", "previous", previous, "current", mode)
		select {
		case h.stateChanged <- struct{}{}:
		default:
		}
	}
	return nil
}

func (h *Host) waitForCredentials(ctx context.Context) (string, string, error) {
	for {
		baseURL, credential := h.store.Credentials()
		if baseURL != "" || credential != "" {
			return baseURL, credential, nil
		}
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-h.credentialsReady:
		}
	}
}

func (h *Host) signalCredentialsReady() {
	select {
	case h.credentialsReady <- struct{}{}:
	default:
	}
}

func (h *Host) retryConnectorStartup(ctx context.Context) {
	if !h.managementMu.TryLock() {
		return
	}
	go func() {
		defer h.managementMu.Unlock()
		_ = h.supervisor.StartFailure(ctx)
	}()
}

func (h *Host) syncRequest() protocol.HostSyncRequest {
	name, _ := os.Hostname()
	acknowledged := make(map[string]string)
	for _, record := range h.store.Connectors() {
		if record.InventoryAcknowledged {
			acknowledged[record.InstallationID] = record.ActiveDigest
		}
	}
	statuses := h.supervisor.Statuses()
	connectors := statuses[:0]
	for _, status := range statuses {
		if digest, ok := acknowledged[status.InstallationID]; ok && digest == status.Manifest.ArtifactDigest {
			connectors = append(connectors, status)
		}
	}
	return protocol.HostSyncRequest{Host: protocol.HostInfo{ProtocolVersion: protocol.HostProtocolVersion, Name: name, Platform: runtime.GOOS, Architecture: platformArchitecture(), AccessMode: h.store.AccessMode(), Version: Version}, Connectors: connectors}
}

func (h *Host) flushInventoryMutations(ctx context.Context, client *ControlClient) error {
	mutations := h.store.PendingInventoryMutations()
	if len(mutations) == 0 {
		return nil
	}
	const workers = 8
	work := make(chan protocol.HostConnectorInventoryMutationRequest)
	failures := make(chan error, len(mutations))
	var wait sync.WaitGroup
	for range min(workers, len(mutations)) {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for mutation := range work {
				if mutation.ManagementAttempt != nil {
					_, found, err := h.store.loadManagementOutcome(mutation.ManagementAttempt.JobID)
					if err != nil {
						failures <- fmt.Errorf("load inventory mutation %s revision %d management outcome: %w", mutation.InstallationID, mutation.Revision, err)
						continue
					}
					if found {
						continue
					}
				}
				response, err := client.InventoryMutation(ctx, mutation)
				if err != nil {
					failures <- fmt.Errorf("deliver inventory mutation %s revision %d: %w", mutation.InstallationID, mutation.Revision, err)
					continue
				}
				if !h.managementMu.TryLock() {
					continue
				}
				before, existed := h.store.Connector(mutation.InstallationID)
				record, applied, err := h.store.AcknowledgeInventoryMutation(mutation, response)
				if err != nil {
					failures <- fmt.Errorf("persist inventory acknowledgement %s revision %d: %w", mutation.InstallationID, mutation.Revision, err)
					h.managementMu.Unlock()
					continue
				}
				if applied && mutation.Kind == protocol.HostConnectorMutationUpsert && (!existed || !slices.Equal(before.StorageOrigins, record.StorageOrigins)) {
					restartCtx, restartCancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
					err = h.supervisor.Start(restartCtx, record.InstallationID)
					restartCancel()
					if err != nil {
						failures <- fmt.Errorf("restart connector %s after inventory acknowledgement: %w", mutation.InstallationID, err)
					}
				}
				h.managementMu.Unlock()
			}
		}()
	}
	for _, mutation := range mutations {
		select {
		case work <- mutation:
		case <-ctx.Done():
			close(work)
			wait.Wait()
			close(failures)
			var result error
			for err := range failures {
				result = errors.Join(result, err)
			}
			return errors.Join(result, ctx.Err())
		}
	}
	close(work)
	wait.Wait()
	close(failures)
	var result error
	for err := range failures {
		result = errors.Join(result, err)
	}
	return result
}

func (h *Host) activeAttempts() ([]protocol.ActiveAttempt, error) {
	h.outboxMu.Lock()
	defer h.outboxMu.Unlock()
	var result []protocol.ActiveAttempt
	seen := make(map[string]bool)
	for _, status := range h.supervisor.Statuses() {
		for _, attempt := range status.ActiveAttempts {
			result = append(result, attempt)
			seen[attempt.AttemptToken] = true
		}
	}
	directory := filepath.Join(h.store.root, "outbox")
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "-terminal.json") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			return nil, err
		}
		message, err := protocol.DecodeHostMessage(body)
		if err != nil || message.ConnectorCompletion == nil {
			return nil, errors.Join(errors.New("connectorhost: corrupt completion outbox"), err)
		}
		completion := message.ConnectorCompletion
		if !seen[completion.Completion.AttemptToken] {
			result = append(result, protocol.ActiveAttempt{JobID: completion.JobID, AttemptToken: completion.Completion.AttemptToken})
			seen[completion.Completion.AttemptToken] = true
		}
	}
	return result, nil
}

func (h *Host) handleWork(ctx context.Context, work protocol.HostWork) {
	switch work.Kind {
	case protocol.HostWorkConnectorJob:
		if work.ConnectorJob == nil {
			return
		}
		h.logger.Info("connector command received", "connector_id", work.ConnectorID, "job_id", work.ConnectorJob.JobID, "kind", work.ConnectorJob.Kind, "operation", work.ConnectorJob.Operation)
		if err := h.supervisor.Dispatch(work.ConnectorID, *work.ConnectorJob); err != nil {
			h.logger.Warn("connector command dispatch failed", "connector_id", work.ConnectorID, "job_id", work.ConnectorJob.JobID)
			completion := protocol.JobCompletion{AttemptToken: work.ConnectorJob.AttemptToken, Status: "error", Error: err.Error()}
			if err := h.ConnectorCompletion(ctx, work.ConnectorID, work.ConnectorJob.JobID, completion); err != nil {
				h.logger.Error("persist dispatch outcome", "error", err)
			}
		}
	case protocol.HostWorkConnectorCancel:
		if work.Cancel != nil {
			h.logger.Info("connector command cancellation received", "connector_id", work.ConnectorID, "job_id", work.Cancel.JobID)
			_ = h.supervisor.Cancel(work.ConnectorID, *work.Cancel)
		}
	case protocol.HostWorkManagementCancel:
		if work.Cancel != nil {
			h.activeManagementMu.Lock()
			if attempt, ok := h.activeManagement[work.Cancel.AttemptToken]; ok && attempt.JobID == work.Cancel.JobID {
				if cancel, ok := h.managementCancels[work.Cancel.AttemptToken]; ok {
					cancel()
				}
			}
			h.activeManagementMu.Unlock()
		}
	default:
		if work.ManagementJob != nil {
			h.activeManagementMu.Lock()
			if _, exists := h.activeManagement[work.ManagementJob.AttemptToken]; exists {
				h.activeManagementMu.Unlock()
				return
			}
			h.activeManagement[work.ManagementJob.AttemptToken] = protocol.ActiveAttempt{JobID: work.ManagementJob.JobID, AttemptToken: work.ManagementJob.AttemptToken}
			commandCtx, cancel := context.WithCancel(ctx)
			h.managementCancels[work.ManagementJob.AttemptToken] = cancel
			h.activeManagementMu.Unlock()
			go func() {
				defer cancel()
				h.handleManagement(commandCtx, work.Kind, work.ConnectorID, *work.ManagementJob)
			}()
		}
	}
}

func (h *Host) handleManagement(parent context.Context, kind protocol.HostWorkKind, connectorID string, job protocol.HostManagementJob) {
	h.logger.Info("management work started", "kind", kind, "job_id", job.JobID, "connector_id", connectorID)
	defer func() {
		h.activeManagementMu.Lock()
		delete(h.activeManagement, job.AttemptToken)
		delete(h.managementCancels, job.AttemptToken)
		h.activeManagementMu.Unlock()
	}()
	h.managementMu.Lock()
	defer h.managementMu.Unlock()
	completion := protocol.HostManagementCompletion{JobID: job.JobID, AttemptToken: job.AttemptToken, Status: "error"}
	sendCompletion := true
	var journal managementOutcome
	ownsTerminalJournal := false
	defer func() {
		if completion.Status == "success" {
			h.logger.Info("management work completed", "kind", kind, "job_id", job.JobID, "connector_id", connectorID, "status", completion.Status)
		} else {
			h.logger.Warn("management work completed", "kind", kind, "job_id", job.JobID, "connector_id", connectorID, "status", completion.Status, "error", completion.Error)
		}
		if !sendCompletion {
			return
		}
		if err := retryControl(context.WithoutCancel(parent), func(ctx context.Context) error { return h.controlClient().ManagementCompletion(ctx, completion) }); err == nil && ownsTerminalJournal {
			if err := h.store.removeManagementOutcome(journal); err != nil {
				h.logger.Error("remove acknowledged management outcome", "job_id", job.JobID, "error", err)
			}
		}
	}()
	if h.runningShell != nil {
		completion.Error = "connectorhost: another management shell attempt is executing"
		return
	}
	_, exists := h.store.Connector(connectorID)
	if !AllowsRemoteManagement(h.store.AccessMode(), kind, exists) {
		completion.Error = "connectorhost: local access policy denied management work"
		return
	}
	if job.JobID == "" || job.AttemptToken == "" || !job.Deadline.After(time.Now()) {
		completion.Error = "connectorhost: invalid or expired management job"
		return
	}
	ctx, cancel := context.WithDeadline(parent, job.Deadline)
	defer cancel()
	journal, found, err := h.store.loadManagementOutcome(job.JobID)
	if err != nil {
		completion.Error = err.Error()
		return
	}
	if found {
		if journal.Kind != kind || journal.ConnectorID != connectorID {
			completion.Error = "connectorhost: management job identity conflicts with its local journal"
			return
		}
		if journal.Status == "running" {
			if err := h.recoverInterruptedManagement(ctx); err != nil {
				sendCompletion = false
				return
			}
			journal, found, err = h.store.loadManagementOutcome(job.JobID)
			if err != nil || !found || journal.Status == "running" {
				sendCompletion = false
				return
			}
		}
		if journal.Status == "success" && journal.InventoryRevision != 0 && journal.AttemptToken != completion.AttemptToken {
			// A replacement attempt must bind its inventory to the new delivery fence.
			current, exists := h.store.Connector(connectorID)
			if !exists {
				sendCompletion = false
				return
			}
			if err := h.store.PutRemoteTransition(current, protocol.ActiveAttempt{JobID: job.JobID, AttemptToken: job.AttemptToken}); err != nil {
				sendCompletion = false
				return
			}
			journal.InventoryRevision = h.remoteInventoryRevision(connectorID, job.JobID)
		}
		journal.AttemptToken = job.AttemptToken
		if err := h.store.saveManagementOutcome(journal); err != nil {
			sendCompletion = false
			return
		}
		completion.InventoryRevision = journal.InventoryRevision
		completion.Status, completion.Output, completion.Error = journal.Status, journal.Output, journal.Error
		ownsTerminalJournal = true
		return
	}
	journal = managementOutcome{JobID: job.JobID, AttemptToken: job.AttemptToken, Kind: kind, ConnectorID: connectorID, Status: "running"}
	if connectorID != "" {
		before, existed := h.store.Connector(connectorID)
		journal.ConnectorExisted = existed
		if existed {
			journal.ConnectorBefore = &before
		}
	}
	if err := h.store.saveManagementOutcome(journal); err != nil {
		completion.Error = err.Error()
		return
	}
	if err := retryControl(ctx, func(ctx context.Context) error {
		return h.controlClient().ManagementEvent(ctx, job.JobID, protocol.HostManagementEvent{AttemptToken: job.AttemptToken, Sequence: 1, Phase: "started", Time: time.Now().UTC()})
	}); err != nil {
		completion.Error = err.Error()
		journal.Status, journal.Error = completion.Status, completion.Error
		if err := h.store.saveManagementOutcome(journal); err != nil {
			sendCompletion = false
		} else {
			ownsTerminalJournal = true
		}
		return
	}
	var output any
	err = nil
	switch kind {
	case protocol.HostWorkShell:
		var input protocol.ShellInput
		if decodeErr := strictJSON(job.Input, &input); decodeErr != nil {
			err = decodeErr
		} else {
			// Shells can invoke authenticated local lifecycle operations. Keep their
			// exact execution ownership while those operations take managementMu.
			h.runningShell = &protocol.ActiveAttempt{JobID: job.JobID, AttemptToken: job.AttemptToken}
			h.managementMu.Unlock()
			func() {
				defer h.managementMu.Lock()
				output, err = ExecuteShell(ctx, input, func(processID int) error {
					h.managementMu.Lock()
					defer h.managementMu.Unlock()
					journal.ProcessID = processID
					return h.store.saveManagementOutcome(journal)
				})
			}()
			h.runningShell = nil
			journal.ProcessID = 0
		}
	case protocol.HostWorkConnectorInstall, protocol.HostWorkConnectorUpdate:
		var input protocol.ConnectorArtifactInput
		if decodeErr := strictJSON(job.Input, &input); decodeErr != nil {
			err = decodeErr
		} else {
			if input.InstallationID != "" && input.InstallationID != connectorID {
				err = errors.New("connectorhost: management connector ID does not match artifact input")
			} else {
				input.InstallationID = connectorID
				persist := func(record ConnectorRecord) error {
					return h.store.PutRemoteTransition(record, protocol.ActiveAttempt{JobID: job.JobID, AttemptToken: job.AttemptToken})
				}
				err = h.installRemote(ctx, input, kind == protocol.HostWorkConnectorUpdate, persist)
			}
		}
	case protocol.HostWorkConnectorRemove:
		err = h.remove(ctx, connectorID, false)
	case protocol.HostWorkConnectorRollback:
		err = h.rollback(ctx, connectorID, func(record ConnectorRecord) error {
			return h.store.PutRemoteTransition(record, protocol.ActiveAttempt{JobID: job.JobID, AttemptToken: job.AttemptToken})
		})
	default:
		err = fmt.Errorf("connectorhost: unsupported management work %q", kind)
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			completion.Status = "timeout"
		} else if errors.Is(err, context.Canceled) {
			completion.Status = "canceled"
		}
		completion.Error = err.Error()
		if completion.Status == "canceled" || completion.Status == "timeout" {
			completion.Error = "connectorhost: management interrupted; effects may already exist: " + err.Error()
		}
		journal.Status, journal.Error = completion.Status, completion.Error
		if saveErr := h.store.saveManagementOutcome(journal); saveErr != nil {
			sendCompletion = false
		} else {
			ownsTerminalJournal = true
		}
		return
	}
	completion.Status = "success"
	if kind == protocol.HostWorkConnectorInstall || kind == protocol.HostWorkConnectorUpdate || kind == protocol.HostWorkConnectorRollback {
		journal.InventoryRevision = h.remoteInventoryRevision(connectorID, job.JobID)
		completion.InventoryRevision = journal.InventoryRevision
		if journal.InventoryRevision == 0 {
			sendCompletion = false
			return
		}
	}
	if output != nil {
		completion.Output, err = json.Marshal(output)
		if err != nil {
			completion.Status, completion.Error = "error", err.Error()
		}
	}
	journal.Status, journal.Output, journal.Error = completion.Status, completion.Output, completion.Error
	if err := h.store.saveManagementOutcome(journal); err != nil {
		sendCompletion = false
	} else {
		ownsTerminalJournal = true
	}
}

func (h *Host) flushManagementOutcomes(ctx context.Context) {
	outcomes, err := h.store.managementOutcomes()
	if err != nil {
		return
	}
	for _, outcome := range outcomes {
		if outcome.Status == "running" {
			continue
		}
		completion := protocol.HostManagementCompletion{JobID: outcome.JobID, AttemptToken: outcome.AttemptToken, Status: outcome.Status, Output: outcome.Output, Error: outcome.Error, InventoryRevision: outcome.InventoryRevision}
		requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := h.controlClient().ManagementCompletion(requestCtx, completion)
		cancel()
		if err == nil {
			if err := h.store.removeManagementOutcome(outcome); err != nil {
				h.logger.Error("remove acknowledged management outcome", "job_id", outcome.JobID, "error", err)
			}
		}
	}
}

func (h *Host) recoverManagementOutcomes(ctx context.Context) {
	if !h.managementMu.TryLock() {
		return
	}
	defer h.managementMu.Unlock()
	_ = h.recoverInterruptedManagement(ctx)
}

func (h *Host) recoverInterruptedManagement(ctx context.Context) error {
	outcomes, err := h.store.managementOutcomes()
	if err != nil {
		return err
	}
	for _, outcome := range outcomes {
		if outcome.Status != "running" {
			continue
		}
		if outcome.Kind == protocol.HostWorkShell && h.runningShell != nil &&
			h.runningShell.JobID == outcome.JobID && h.runningShell.AttemptToken == outcome.AttemptToken {
			continue
		}
		outcome.Status, outcome.Error = "error", "connectorhost: management operation was interrupted"
		if outcome.Kind == protocol.HostWorkShell {
			if err := terminateInterruptedShell(outcome.ProcessID); err != nil {
				outcome.Error = err.Error()
			}
			outcome.ProcessID = 0
			if err := h.store.saveManagementOutcome(outcome); err != nil {
				return err
			}
			continue
		}
		current, exists := h.store.Connector(outcome.ConnectorID)
		switch outcome.Kind {
		case protocol.HostWorkConnectorInstall:
			if !outcome.ConnectorExisted && exists {
				if startErr := h.supervisor.Start(ctx, outcome.ConnectorID); startErr == nil {
					outcome.Status, outcome.Error = "success", ""
				} else {
					if err := h.store.RemoveRemoteConnector(outcome.ConnectorID); err != nil {
						return err
					}
					if err := os.RemoveAll(filepath.Join(h.store.root, "connectors", outcome.ConnectorID)); err != nil {
						return err
					}
					outcome.Error = startErr.Error()
				}
			}
		case protocol.HostWorkConnectorUpdate:
			activated := outcome.ConnectorBefore != nil && exists && h.remoteInventoryRevision(outcome.ConnectorID, outcome.JobID) != 0
			if activated {
				if startErr := h.supervisor.Start(ctx, outcome.ConnectorID); startErr == nil {
					outcome.Status, outcome.Error = "success", ""
				} else {
					outcome.Error = startErr.Error()
				}
			}
			if outcome.Status != "success" && outcome.ConnectorBefore != nil {
				if err := h.store.PutRemoteConnector(*outcome.ConnectorBefore); err != nil {
					return err
				}
				_ = h.supervisor.Start(ctx, outcome.ConnectorID)
			}
		case protocol.HostWorkConnectorRollback:
			activated := outcome.ConnectorBefore != nil && exists && rollbackSlotsSwapped(current, *outcome.ConnectorBefore)
			if activated {
				if startErr := h.supervisor.Start(ctx, outcome.ConnectorID); startErr == nil {
					outcome.Status, outcome.Error = "success", ""
				} else {
					outcome.Error = startErr.Error()
				}
			}
			if outcome.Status != "success" && outcome.ConnectorBefore != nil {
				if err := h.store.PutRemoteConnector(*outcome.ConnectorBefore); err != nil {
					return err
				}
				_ = h.supervisor.Start(ctx, outcome.ConnectorID)
			}
		case protocol.HostWorkConnectorRemove:
			if !exists {
				if err := os.RemoveAll(filepath.Join(h.store.root, "connectors", outcome.ConnectorID)); err != nil {
					return err
				}
				outcome.Status, outcome.Error = "success", ""
			} else if h.remove(ctx, outcome.ConnectorID, false) == nil {
				outcome.Status, outcome.Error = "success", ""
			}
		default:
			outcome.Error = "connectorhost: unsupported interrupted management operation"
		}
		if outcome.Status == "success" && (outcome.Kind == protocol.HostWorkConnectorUpdate || outcome.Kind == protocol.HostWorkConnectorRollback) {
			outcome.InventoryRevision = h.remoteInventoryRevision(outcome.ConnectorID, outcome.JobID)
			if outcome.InventoryRevision == 0 {
				return errors.New("connectorhost: recovered management transition has no durable inventory")
			}
		}
		if err := h.store.saveManagementOutcome(outcome); err != nil {
			return err
		}
	}
	return nil
}

func rollbackSlotsSwapped(current, before ConnectorRecord) bool {
	return before.PreviousManifest != nil && current.PreviousManifest != nil &&
		current.ActiveDigest == before.PreviousDigest && current.PreviousDigest == before.ActiveDigest &&
		current.Filename == before.PreviousFilename && current.PreviousFilename == before.Filename &&
		settingsEqual(current.Settings, before.PreviousSettings) && settingsEqual(current.PreviousSettings, before.Settings) &&
		slices.Equal(current.StorageOrigins, before.PreviousStorageOrigins) && slices.Equal(current.PreviousStorageOrigins, before.StorageOrigins) &&
		manifestsEqual(current.Manifest, *before.PreviousManifest) && manifestsEqual(*current.PreviousManifest, before.Manifest)
}

func settingsEqual(left, right json.RawMessage) bool {
	if bytes.Equal(left, right) {
		return true
	}
	leftJSON, leftErr := protocol.CanonicalJSON(left)
	rightJSON, rightErr := protocol.CanonicalJSON(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func manifestsEqual(left, right protocol.Manifest) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func (h *Host) remoteInventoryRevision(connectorID, jobID string) uint64 {
	for _, mutation := range h.store.PendingInventoryMutations() {
		if mutation.InstallationID == connectorID && mutation.ManagementAttempt != nil && mutation.ManagementAttempt.JobID == jobID {
			return mutation.Revision
		}
	}
	return 0
}

func (h *Host) installRemote(ctx context.Context, input protocol.ConnectorArtifactInput, update bool, persist func(ConnectorRecord) error) error {
	if err := validateHostStorageOrigins(input.StorageOrigins); err != nil {
		return fmt.Errorf("connectorhost: artifact storage origins: %w", err)
	}
	old, exists := h.store.Connector(input.InstallationID)
	if update != exists {
		if update {
			return errors.New("connectorhost: update requires an existing connector")
		}
		return errors.New("connectorhost: connector is already installed; use update")
	}
	if !update && len(h.store.Connectors()) >= protocol.MaxHostedConnectors {
		return errors.New("connectorhost: connector installation limit reached")
	}
	settings := input.Settings
	if len(settings) == 0 && exists {
		settings = old.Settings
		input.StorageOrigins = old.StorageOrigins
	}
	record, err := h.installer.Stage(ctx, input, settings)
	if err != nil {
		h.cleanupStagingFailure(input.InstallationID, old, exists)
		return err
	}
	if exists {
		record.DisplayName = old.DisplayName
		record.PreviousDigest, record.PreviousFilename = old.ActiveDigest, old.Filename
		record.PreviousSettings = append(json.RawMessage(nil), old.Settings...)
		record.PreviousStorageOrigins = append([]string(nil), old.StorageOrigins...)
		previousManifest := old.Manifest
		record.PreviousManifest = &previousManifest
	}
	if err := h.supervisor.Activate(ctx, record, func() error { return persist(record) }); err != nil {
		restoreErr := h.store.rewriteCurrentState()
		if exists {
			restoreErr = errors.Join(restoreErr, h.supervisor.Start(context.Background(), old.InstallationID))
			h.cleanupFailedCandidate(old, record)
		} else {
			_ = os.RemoveAll(filepath.Join(h.store.root, "connectors", record.InstallationID))
		}
		return errors.Join(fmt.Errorf("connectorhost: candidate activation failed and was rolled back: %w", err), restoreErr)
	}
	h.cleanupConnectorArtifacts(record)
	return nil
}

func (h *Host) Remove(ctx context.Context, id string) error {
	h.managementMu.Lock()
	defer h.managementMu.Unlock()
	return h.remove(ctx, id, true)
}

func (h *Host) remove(ctx context.Context, id string, local bool) error {
	if local {
		if err := validateInventoryInstallationID(id); err != nil {
			return err
		}
	}
	if _, exists := h.store.Connector(id); !exists {
		if !local {
			// A failed install can reserve a server slot without a local record.
			return h.supervisor.Stop(ctx, id)
		}
		return fmt.Errorf("connectorhost: connector %q is not installed", id)
	}
	if local && !h.store.CanEnqueueInventoryMutation(id) {
		return errors.New("connectorhost: pending inventory mutation limit reached")
	}
	if err := h.supervisor.Stop(ctx, id); err != nil {
		return err
	}
	var err error
	if local {
		err = h.store.RemoveLocalConnector(id)
	} else {
		err = h.store.RemoveRemoteConnector(id)
	}
	if err != nil {
		_ = h.supervisor.Start(context.Background(), id)
		return err
	}
	return os.RemoveAll(filepath.Join(h.store.root, "connectors", id))
}

func (h *Host) Rollback(ctx context.Context, id string) error {
	h.managementMu.Lock()
	defer h.managementMu.Unlock()
	return h.rollback(ctx, id, h.store.PutLocalConnector)
}

func (h *Host) rollback(ctx context.Context, id string, persist func(ConnectorRecord) error) error {
	if err := validateInventoryInstallationID(id); err != nil {
		return err
	}
	record, exists := h.store.Connector(id)
	if !exists {
		return fmt.Errorf("connectorhost: connector %q is not installed", id)
	}
	if record.PreviousDigest == "" || record.PreviousManifest == nil {
		return errors.New("connectorhost: connector has no rollback slot")
	}
	record.ActiveDigest, record.PreviousDigest = record.PreviousDigest, record.ActiveDigest
	record.Filename, record.PreviousFilename = record.PreviousFilename, record.Filename
	record.Settings, record.PreviousSettings = record.PreviousSettings, record.Settings
	record.StorageOrigins, record.PreviousStorageOrigins = record.PreviousStorageOrigins, record.StorageOrigins
	currentManifest := record.Manifest
	record.Manifest, record.PreviousManifest = *record.PreviousManifest, &currentManifest
	if err := h.supervisor.Activate(ctx, record, func() error { return persist(record) }); err != nil {
		restoreErr := h.store.rewriteCurrentState()
		restoreErr = errors.Join(restoreErr, h.supervisor.Start(context.Background(), id))
		h.cleanupFailedCandidate(record, record)
		return errors.Join(fmt.Errorf("connectorhost: rollback candidate failed readiness and active slot was restored: %w", err), restoreErr)
	}
	h.cleanupConnectorArtifacts(record)
	return nil
}

func (h *Host) InstallLocal(ctx context.Context, input LocalArtifactInput, update bool) (ConnectorRecord, error) {
	h.managementMu.Lock()
	defer h.managementMu.Unlock()
	return h.installLocal(ctx, input, update)
}

func (h *Host) installLocal(ctx context.Context, input LocalArtifactInput, update bool) (ConnectorRecord, error) {
	if err := validateInventoryInstallationID(input.InstallationID); err != nil {
		return ConnectorRecord{}, err
	}
	old, exists := h.store.Connector(input.InstallationID)
	if update != exists {
		if update {
			return ConnectorRecord{}, errors.New("connectorhost: update requires an existing connector")
		}
		return ConnectorRecord{}, errors.New("connectorhost: connector is already installed; use update")
	}
	if !update && len(h.store.Connectors()) >= protocol.MaxHostedConnectors {
		return ConnectorRecord{}, errors.New("connectorhost: connector installation limit reached")
	}
	if update && len(input.Settings) == 0 {
		input.Settings = old.Settings
	}
	record, err := h.installer.StageLocal(ctx, input)
	if err != nil {
		h.cleanupStagingFailure(input.InstallationID, old, exists)
		return ConnectorRecord{}, err
	}
	if exists {
		record.DisplayName = old.DisplayName
		record.InventoryAcknowledged = old.InventoryAcknowledged
		record.PreviousDigest, record.PreviousFilename = old.ActiveDigest, old.Filename
		record.PreviousSettings = append(json.RawMessage(nil), old.Settings...)
		record.PreviousStorageOrigins = append([]string(nil), old.StorageOrigins...)
		previousManifest := old.Manifest
		record.PreviousManifest = &previousManifest
	}
	if err := h.supervisor.Activate(ctx, record, func() error { return h.store.PutLocalConnector(record) }); err != nil {
		restoreErr := h.store.rewriteCurrentState()
		if exists {
			restoreErr = errors.Join(restoreErr, h.supervisor.Start(context.Background(), old.InstallationID))
			h.cleanupFailedCandidate(old, record)
		} else {
			_ = os.RemoveAll(filepath.Join(h.store.root, "connectors", record.InstallationID))
		}
		return ConnectorRecord{}, errors.Join(fmt.Errorf("connectorhost: candidate activation failed and was rolled back: %w", err), restoreErr)
	}
	h.cleanupConnectorArtifacts(record)
	return record, nil
}

func (h *Host) Close(ctx context.Context) error {
	return h.supervisor.Close(ctx)
}

func (h *Host) cleanupConnectorArtifacts(record ConnectorRecord) {
	directory := filepath.Join(h.store.root, "connectors", record.InstallationID, "artifacts")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.Name() != record.ActiveDigest && entry.Name() != record.PreviousDigest {
			_ = os.RemoveAll(filepath.Join(directory, entry.Name()))
		}
	}
}

func (h *Host) cleanupFailedCandidate(active, candidate ConnectorRecord) {
	if candidate.ActiveDigest != active.ActiveDigest && candidate.ActiveDigest != active.PreviousDigest {
		_ = os.RemoveAll(filepath.Join(h.store.root, "connectors", candidate.InstallationID, "artifacts", candidate.ActiveDigest))
	}
	_ = os.RemoveAll(filepath.Join(h.store.root, "connectors", candidate.InstallationID, "staging"))
}

func (h *Host) cleanupStagingFailure(id string, active ConnectorRecord, exists bool) {
	if validateInstallationID(id) != nil {
		return
	}
	directory := filepath.Join(h.store.root, "connectors", id)
	if !exists {
		_ = os.RemoveAll(directory)
		return
	}
	_ = os.RemoveAll(filepath.Join(directory, "staging"))
	h.cleanupConnectorArtifacts(active)
}

func (h *Host) CleanupStaging() {
	directory := filepath.Join(h.store.root, "connectors")
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		return
	}
	for _, entry := range entries {
		record, exists := h.store.Connector(entry.Name())
		if !exists || !entry.IsDir() {
			_ = os.RemoveAll(filepath.Join(directory, entry.Name()))
			continue
		}
		_ = os.RemoveAll(filepath.Join(directory, record.InstallationID, "staging"))
		h.cleanupConnectorArtifacts(record)
	}
}

func (h *Host) ConnectorEvent(ctx context.Context, connectorID, jobID string, event protocol.JobEvent) error {
	return h.enqueueOutcome(protocol.HostMessage{ConnectorEvent: &protocol.HostConnectorEvent{ConnectorID: connectorID, JobID: jobID, Event: event}}, jobID, event.AttemptToken, fmt.Sprintf("%020d", event.Sequence))
}
func (h *Host) ConnectorCompletion(ctx context.Context, connectorID, jobID string, completion protocol.JobCompletion) error {
	if completion.Status == "success" {
		h.logger.Info("connector command completed", "connector_id", connectorID, "job_id", jobID, "status", completion.Status)
	} else {
		h.logger.Warn("connector command completed", "connector_id", connectorID, "job_id", jobID, "status", completion.Status)
	}
	return h.enqueueOutcome(protocol.HostMessage{ConnectorCompletion: &protocol.HostConnectorCompletion{ConnectorID: connectorID, JobID: jobID, Completion: completion}}, jobID, completion.AttemptToken, "terminal")
}
func (h *Host) controlClient() *ControlClient {
	h.clientMu.RLock()
	defer h.clientMu.RUnlock()
	return h.client
}
func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (h *Host) managementAttempts() []protocol.ActiveAttempt {
	h.activeManagementMu.RLock()
	defer h.activeManagementMu.RUnlock()
	result := make([]protocol.ActiveAttempt, 0, len(h.activeManagement))
	for _, attempt := range h.activeManagement {
		result = append(result, attempt)
	}
	return result
}

func retryControl(ctx context.Context, operation func(context.Context) error) error {
	var err error
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt < 5; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = operation(attemptCtx)
		cancel()
		if err == nil {
			return nil
		}
		if sleepContext(ctx, backoff) != nil {
			return errors.Join(err, ctx.Err())
		}
		backoff *= 2
	}
	return err
}
