package connectorhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/airlockrun/agentsdk/connector/protocol"
)

const (
	childWriteTimeout = 5 * time.Second
	childStopTimeout  = 10 * time.Second
)

var ErrIncompatibleChild = errors.New("connectorhost: installed connector protocol is incompatible; rebuild the connector for child V2")

type EventSink interface {
	ConnectorEvent(context.Context, string, string, protocol.JobEvent) error
	ConnectorCompletion(context.Context, string, string, protocol.JobCompletion) error
}

type Supervisor struct {
	store              *Store
	sink               EventSink
	ctx                context.Context
	cancel             context.CancelFunc
	mu                 sync.RWMutex
	dispatch           sync.Mutex
	lifecycle          sync.Mutex
	watchers           sync.WaitGroup
	children           map[string]*childProcess
	failures           map[string]string
	persistenceFailure chan error
}

type childProcess struct {
	id           string
	command      *exec.Cmd
	input        io.WriteCloser
	encoder      *protocol.ChildEncoder
	terminate    func() error
	done         chan struct{}
	processDone  chan error
	outputDone   chan struct{}
	finishOnce   sync.Once
	err          error
	cleanupError error
	stopping     atomic.Bool
	mu           sync.RWMutex
	ready        protocol.ChildReady
	active       map[string]protocol.JobRequest
}

func NewSupervisor(store *Store, sink EventSink) *Supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	return &Supervisor{store: store, sink: sink, ctx: ctx, cancel: cancel, children: make(map[string]*childProcess), failures: make(map[string]string), persistenceFailure: make(chan error, 1)}
}

func (s *Supervisor) StartAll(ctx context.Context) error {
	if err := s.store.recoverActivationIntents(); err != nil {
		return err
	}
	var result error
	for _, record := range s.store.Connectors() {
		if err := s.Start(ctx, record.InstallationID); err != nil && !errors.Is(err, ErrIncompatibleChild) && !errors.Is(err, ErrRecoveryRequired) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func (s *Supervisor) StartFailure(ctx context.Context) error {
	compatible := make(map[string]bool)
	for _, record := range s.store.Connectors() {
		compatible[record.InstallationID] = runnableConnector(record) && !held(record)
	}
	s.mu.RLock()
	ids := make([]string, 0, len(s.failures))
	for id := range s.failures {
		if s.children[id] == nil && compatible[id] {
			ids = append(ids, id)
		}
	}
	s.mu.RUnlock()
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	return s.Start(ctx, ids[0])
}

func (s *Supervisor) Start(ctx context.Context, id string) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	record, ok := s.store.Connector(id)
	if !ok {
		return fmt.Errorf("connectorhost: connector %q is not installed", id)
	}
	if held(record) {
		return ErrRecoveryRequired
	}
	if err := s.stop(ctx, id, false); err != nil {
		if errors.Is(err, ErrProcessCleanupUncertain) {
			if holdErr := s.store.holdUnverifiedSupervision(id, err); holdErr != nil {
				return errors.Join(err, holdErr)
			}
			return ErrRecoveryRequired
		}
		return err
	}
	child, err := s.launch(ctx, record, false)
	if err != nil {
		s.mu.Lock()
		s.failures[id] = err.Error()
		s.mu.Unlock()
		if errors.Is(err, ErrProcessCleanupUncertain) {
			if holdErr := s.store.holdUnverifiedSupervision(id, err); holdErr != nil {
				return errors.Join(err, holdErr)
			}
			return ErrRecoveryRequired
		}
		return err
	}
	s.mu.Lock()
	s.children[id] = child
	delete(s.failures, id)
	s.mu.Unlock()
	s.watchers.Add(1)
	go s.watch(id, child)
	return nil
}

func (s *Supervisor) Activate(ctx context.Context, record ConnectorRecord) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if err := s.store.admitConnector(record); err != nil {
		return err
	}
	if !runnableConnector(record) {
		return ErrIncompatibleChild
	}
	if record.Activation == nil {
		return errors.New("connectorhost: explicit activation intent is required")
	}
	if current, exists := s.store.Connector(record.InstallationID); exists && held(current) {
		evidence := current.Activation.Observation
		s.mu.RLock()
		owned := s.children[record.InstallationID] != nil
		s.mu.RUnlock()
		if evidence.CandidateProcess == "unknown" || evidence.OldProcess == "unknown" && !owned {
			cleanupCtx, cancel := context.WithTimeout(ctx, childStopTimeout)
			err := s.store.verifyInstallationCleanup(cleanupCtx, record.InstallationID, true)
			cancel()
			if err != nil {
				return err
			}
			if !s.store.hasExecutionEvidence(record.InstallationID) {
				return errors.New("connectorhost: native cleanup evidence is unavailable; reboot or restore an operator-reviewed compatible state root")
			}
		}
	}
	if err := verifyArtifactFile(s.store.Executable(record), record.ActiveDigest); err != nil {
		return err
	}
	if before := record.Activation.Before; before != nil {
		if err := verifyArtifactFile(s.store.Executable(*before), before.ActiveDigest); err != nil {
			return fmt.Errorf("connectorhost: prior artifact retention: %w", err)
		}
		if before.PreviousDigest != "" {
			previous := *before
			previous.ActiveDigest, previous.Filename = before.PreviousDigest, before.PreviousFilename
			if err := verifyArtifactFile(s.store.Executable(previous), previous.ActiveDigest); err != nil {
				return fmt.Errorf("connectorhost: previous recovery artifact retention: %w", err)
			}
		}
	}
	if err := s.store.beginActivation(record); err != nil {
		return err
	}
	if err := s.stop(ctx, record.InstallationID, true); err != nil {
		return errors.Join(err, s.store.settleActivation(record, err))
	}
	record.Activation.Observation.OldProcess = "stopped"
	if record.Activation.Before != nil && record.Activation.Observation.BestEffortCleanup {
		record.Activation.Observation.OldProcess = "unknown"
	}
	record.Activation.Observation.Stage = "launching"
	if err := s.store.PutConnector(record); err != nil {
		return fmt.Errorf("%w: %w", ErrActivationPersistence, err)
	}
	child, err := s.launch(ctx, record, true)
	if err != nil {
		if errors.Is(err, ErrActivationPersistence) {
			return err
		}
		return errors.Join(err, s.store.settleActivation(record, err))
	}
	record.Activation.Observation.Stage = "commit"
	if err := s.store.PutConnector(record); err != nil {
		return errors.Join(ErrActivationPersistence, err, terminateChild(child))
	}
	if err := s.store.settleActivation(record, nil); err != nil {
		cleanupErr := terminateChild(child)
		return errors.Join(err, cleanupErr)
	}
	s.mu.Lock()
	s.children[record.InstallationID] = child
	delete(s.failures, record.InstallationID)
	s.mu.Unlock()
	s.watchers.Add(1)
	go s.watch(record.InstallationID, child)
	return nil
}

func (s *Supervisor) launch(ctx context.Context, record ConnectorRecord, intentional bool) (*childProcess, error) {
	if !runnableConnector(record) {
		return nil, ErrIncompatibleChild
	}
	executable := s.store.Executable(record)
	if err := verifyArtifactFile(executable, record.ActiveDigest); err != nil {
		return nil, fmt.Errorf("connectorhost: verify installed connector %q: %w", record.InstallationID, err)
	}
	command := exec.Command(executable)
	command.Dir = filepath.Dir(executable)
	execution, err := s.store.prepareExecution(command, record.InstallationID, "runtime", intentional)
	if err != nil {
		return nil, err
	}
	launched := false
	defer func() {
		if !launched {
			execution.close()
		}
	}()
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	// Own the read end so Wait cannot close it before buffered frames drain.
	stdout, stdoutWriter, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	command.Stdout = stdoutWriter
	defer stdoutWriter.Close()
	log, err := s.openLog(record.InstallationID)
	if err != nil {
		_ = stdout.Close()
		_ = stdin.Close()
		return nil, err
	}
	command.Stderr = log
	if err := command.Start(); err != nil {
		_ = stdout.Close()
		_ = stdin.Close()
		_ = log.Close()
		return nil, err
	}
	_ = stdoutWriter.Close()
	if err := execution.started(command, stdin); err != nil {
		_ = stdin.Close()
		_ = command.Wait()
		_ = stdout.Close()
		_ = log.Close()
		return nil, err
	}
	child := &childProcess{id: record.InstallationID, command: command, input: stdin, encoder: protocol.NewChildEncoder(stdin), terminate: func() error {
		_ = execution.stop()
		_ = stdin.Close()
		return nil
	}, done: make(chan struct{}), processDone: make(chan error, 1), outputDone: make(chan struct{}), active: make(map[string]protocol.JobRequest)}
	go func() {
		defer execution.close()
		err := command.Wait()
		cleanupErr := s.store.verifyExecutionStopped(execution.record)
		if cleanupErr != nil {
			// An exact completed best-effort attempt still lacks stopped-tree
			// proof. Drain buffered frames without letting escaped pipe writers
			// block settlement beyond the existing stop budget.
			if execution.record.CleanupMethod == "best-effort" && s.store.verifyExecutionCleanup(execution.record, true) == nil {
				if deadlineErr := stdout.SetReadDeadline(time.Now().Add(childStopTimeout)); deadlineErr != nil {
					cleanupErr = errors.Join(cleanupErr, deadlineErr)
					_ = stdout.Close()
				}
			} else {
				_ = stdout.Close()
			}
			err = errors.Join(err, cleanupErr)
		}
		child.mu.Lock()
		child.cleanupError = cleanupErr
		child.mu.Unlock()
		_ = log.Close()
		child.finish(err)
		child.processDone <- err
		close(child.processDone)
	}()
	launched = true
	if record.Activation != nil && record.Activation.Observation.Phase == "activating" {
		record.Activation.Observation.Stage = "readiness"
		if err := s.store.PutConnector(record); err != nil {
			// No output decoder owns stdout yet; close it before stopping.
			_ = stdout.Close()
			close(child.outputDone)
			return nil, errors.Join(ErrActivationPersistence, err, terminateChild(child))
		}
	}
	decoder := protocol.NewChildDecoder(stdout)
	first := make(chan error, 1)
	go func() {
		defer stdout.Close()
		defer close(child.outputDone)
		var envelope protocol.ChildEnvelope
		if err := decoder.Decode(&envelope); err != nil {
			first <- err
			child.finish(err)
			return
		}
		if envelope.Type != protocol.ChildMessageReady || envelope.Ready.ProtocolVersion != protocol.ChildProtocolVersion {
			err := errors.New("connectorhost: child returned invalid readiness handshake")
			first <- err
			child.finish(err)
			return
		}
		child.setReady(*envelope.Ready)
		if envelope.Ready.Readiness != protocol.ReadinessReady {
			err := fmt.Errorf("connectorhost: connector is %s: %s", envelope.Ready.Readiness, envelope.Ready.Error)
			first <- err
			child.finish(err)
			return
		}
		if !manifestsEqual(envelope.Ready.Manifest, record.Manifest) {
			err := errors.New("connectorhost: child readiness manifest does not match installed record")
			first <- err
			child.finish(err)
			return
		}
		first <- nil
		for {
			if err := decoder.Decode(&envelope); err != nil {
				_ = child.terminate()
				child.finish(err)
				return
			}
			switch envelope.Type {
			case protocol.ChildMessageEvent:
				job, ok := child.job(envelope.Event.AttemptToken)
				if ok && s.sink != nil {
					if err := s.sink.ConnectorEvent(s.ctx, child.id, job.JobID, *envelope.Event); err != nil {
						child.finish(err)
						_ = child.terminate()
						return
					}
				}
			case protocol.ChildMessageCompletion:
				job, ok := child.job(envelope.Completion.AttemptToken)
				if ok && s.sink != nil {
					if err := s.sink.ConnectorCompletion(context.WithoutCancel(s.ctx), child.id, job.JobID, *envelope.Completion); err != nil {
						child.finish(err)
						_ = child.terminate()
						return
					}
				}
				child.removeJob(envelope.Completion.AttemptToken)
			case protocol.ChildMessageReady:
				child.setReady(*envelope.Ready)
			default:
				err := fmt.Errorf("connectorhost: child sent invalid message %q", envelope.Type)
				_ = child.terminate()
				child.finish(err)
				return
			}
		}
	}()
	initialization := protocol.ChildInitialize{ProtocolVersion: protocol.ChildProtocolVersion, InstallationID: record.InstallationID, Settings: record.Settings, StateDirectory: s.store.ChildStateDirectory(record.InstallationID), StorageOrigins: record.StorageOrigins}
	readyCtx, readyCancel := context.WithTimeout(ctx, 30*time.Second)
	defer readyCancel()
	if err := child.encode(readyCtx, protocol.ChildEnvelope{Type: protocol.ChildMessageInitialize, Initialize: &initialization}); err != nil {
		return nil, errors.Join(err, terminateChild(child))
	}
	select {
	case err := <-first:
		if err != nil {
			return nil, errors.Join(err, terminateChild(child))
		}
		return child, nil
	case <-readyCtx.Done():
		cleanupErr := terminateChild(child)
		if ctx.Err() != nil {
			return nil, errors.Join(ctx.Err(), cleanupErr)
		}
		return nil, errors.Join(context.DeadlineExceeded, errors.New("connectorhost: connector readiness timed out"), cleanupErr)
	}
}

func (s *Supervisor) watch(id string, child *childProcess) {
	defer s.watchers.Done()
	err := s.settleChild(child)
	if child.stopping.Load() || s.ctx.Err() != nil {
		return
	}
	if errors.Is(err, ErrProcessCleanupUncertain) {
		s.lifecycle.Lock()
		defer s.lifecycle.Unlock()
		s.mu.RLock()
		owned := s.children[id] == child
		s.mu.RUnlock()
		if owned && !child.stopping.Load() {
			if holdErr := s.store.holdUnverifiedSupervision(id, err); holdErr != nil {
				s.mu.Lock()
				s.failures[id] = holdErr.Error()
				s.mu.Unlock()
				select {
				case s.persistenceFailure <- errors.Join(ErrActivationPersistence, holdErr):
				default:
				}
				s.cancel()
			}
		}
		return
	}
	child.mu.Lock()
	child.ready.Readiness, child.ready.Error = protocol.ReadinessOffline, err.Error()
	child.mu.Unlock()
	backoff := time.Second
	for s.ctx.Err() == nil {
		timer := time.NewTimer(backoff)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		s.lifecycle.Lock()
		if child.stopping.Load() || s.ctx.Err() != nil {
			s.lifecycle.Unlock()
			return
		}
		record, ok := s.store.Connector(id)
		if !ok {
			s.lifecycle.Unlock()
			return
		}
		if held(record) {
			s.lifecycle.Unlock()
			return
		}
		next, launchErr := s.launch(s.ctx, record, false)
		if launchErr != nil {
			s.mu.Lock()
			s.failures[id] = launchErr.Error()
			s.mu.Unlock()
			if errors.Is(launchErr, ErrProcessCleanupUncertain) {
				if holdErr := s.store.holdUnverifiedSupervision(id, launchErr); holdErr != nil {
					select {
					case s.persistenceFailure <- errors.Join(ErrActivationPersistence, holdErr):
					default:
					}
					s.cancel()
				}
				s.lifecycle.Unlock()
				return
			}
			s.lifecycle.Unlock()
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		s.mu.Lock()
		installed := s.children[id] == child
		if installed {
			s.children[id] = next
			delete(s.failures, id)
		}
		s.mu.Unlock()
		if !installed {
			next.stopping.Store(true)
			stopCtx, cancel := context.WithTimeout(context.Background(), childStopTimeout)
			_ = stopChild(stopCtx, next)
			cancel()
			s.lifecycle.Unlock()
			return
		}
		child = next
		s.lifecycle.Unlock()
		err = s.settleChild(child)
		if child.stopping.Load() {
			return
		}
		child.mu.Lock()
		child.ready.Readiness, child.ready.Error = protocol.ReadinessOffline, err.Error()
		child.mu.Unlock()
		backoff = time.Second
	}
}

func (s *Supervisor) settleChild(child *childProcess) error {
	<-child.done
	<-child.processDone
	<-child.outputDone
	err := child.waitError()
	child.mu.RLock()
	err = errors.Join(err, child.cleanupError)
	unfinished := make([]protocol.JobRequest, 0, len(child.active))
	for _, job := range child.active {
		unfinished = append(unfinished, job)
	}
	child.mu.RUnlock()
	for _, job := range unfinished {
		if s.sink != nil {
			if sinkErr := s.sink.ConnectorCompletion(context.WithoutCancel(s.ctx), child.id, job.JobID, protocol.JobCompletion{AttemptToken: job.AttemptToken, Status: "error", Error: "connectorhost: child exited before reporting completion"}); sinkErr != nil {
				err = errors.Join(err, sinkErr)
			}
		}
		child.removeJob(job.AttemptToken)
	}
	return err
}

func (s *Supervisor) Stop(ctx context.Context, id string) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	return s.stop(ctx, id, true)
}

func (s *Supervisor) stop(ctx context.Context, id string, intentional bool) error {
	cleanupCtx, cancel := context.WithTimeout(ctx, childStopTimeout)
	defer cancel()
	s.mu.Lock()
	child := s.children[id]
	s.mu.Unlock()
	if child == nil {
		return s.store.verifyInstallationCleanup(cleanupCtx, id, intentional)
	}
	if err := stopChild(cleanupCtx, child); err != nil {
		return err
	}
	if err := s.store.verifyInstallationCleanup(cleanupCtx, id, intentional); err != nil {
		return err
	}
	s.mu.Lock()
	if s.children[id] == child {
		delete(s.children, id)
		delete(s.failures, id)
	}
	s.mu.Unlock()
	return nil
}

func stopChild(ctx context.Context, child *childProcess) error {
	child.stopping.Store(true)
	select {
	case <-child.processDone:
		return nil
	default:
	}
	stopCtx, cancel := context.WithTimeout(ctx, childStopTimeout)
	defer cancel()
	child.mu.RLock()
	active := make([]protocol.JobRequest, 0, len(child.active))
	for _, job := range child.active {
		active = append(active, job)
	}
	child.mu.RUnlock()
	for _, job := range active {
		message := protocol.ChildCancel{JobID: job.JobID, AttemptToken: job.AttemptToken}
		if err := child.encode(stopCtx, protocol.ChildEnvelope{Type: protocol.ChildMessageCancel, Cancel: &message}); err != nil {
			cleanupErr := terminateChild(child)
			if ctx.Err() != nil {
				return errors.Join(ctx.Err(), cleanupErr)
			}
			return errors.Join(errors.New("connectorhost: connector did not stop gracefully"), cleanupErr)
		}
	}
	_ = child.input.Close()
	select {
	case <-child.processDone:
		return nil
	case <-stopCtx.Done():
		cleanupErr := terminateChild(child)
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), cleanupErr)
		}
		return errors.Join(errors.New("connectorhost: connector did not stop gracefully"), cleanupErr)
	}
}

func (s *Supervisor) Close(ctx context.Context) error {
	s.cancel()
	s.mu.RLock()
	ids := make([]string, 0, len(s.children))
	for id := range s.children {
		ids = append(ids, id)
	}
	s.mu.RUnlock()
	var result error
	for _, id := range ids {
		result = errors.Join(result, s.Stop(ctx, id))
	}
	done := make(chan struct{})
	go func() { s.watchers.Wait(); close(done) }()
	select {
	case <-done:
		return result
	case <-ctx.Done():
		return errors.Join(result, ctx.Err())
	}
}

func (s *Supervisor) Dispatch(id string, job protocol.JobRequest) error {
	if job.RequestContractVersion != protocol.RequestContractVersion {
		return errors.New("connectorhost: incompatible connector request lifetime contract; reconcile the task before submitting new work")
	}
	s.dispatch.Lock()
	defer s.dispatch.Unlock()
	if record, exists := s.store.Connector(id); exists && held(record) {
		return ErrRecoveryRequired
	}
	if s.ActiveCount() >= protocol.MaxActiveAttempts {
		return errors.New("connectorhost: active connector attempt limit reached")
	}
	s.mu.RLock()
	child := s.children[id]
	s.mu.RUnlock()
	if child == nil {
		return fmt.Errorf("connectorhost: connector %q is offline", id)
	}
	child.mu.Lock()
	if child.ready.Readiness != protocol.ReadinessReady {
		child.mu.Unlock()
		return fmt.Errorf("connectorhost: connector %q is not ready", id)
	}
	if _, exists := child.active[job.AttemptToken]; exists {
		child.mu.Unlock()
		return errors.New("connectorhost: duplicate active attempt token")
	}
	child.active[job.AttemptToken] = job
	child.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), childWriteTimeout)
	err := child.encode(ctx, protocol.ChildEnvelope{Type: protocol.ChildMessageJob, Job: &job})
	cancel()
	if err != nil {
		child.removeJob(job.AttemptToken)
		return err
	}
	return nil
}

func (s *Supervisor) ActiveCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total := 0
	for _, child := range s.children {
		child.mu.RLock()
		total += len(child.active)
		child.mu.RUnlock()
	}
	return total
}

func (s *Supervisor) Cancel(id string, cancel protocol.ChildCancel) error {
	s.mu.RLock()
	child := s.children[id]
	s.mu.RUnlock()
	if child == nil {
		return nil
	}
	ctx, stop := context.WithTimeout(context.Background(), childWriteTimeout)
	defer stop()
	return child.encode(ctx, protocol.ChildEnvelope{Type: protocol.ChildMessageCancel, Cancel: &cancel})
}

func (s *Supervisor) Statuses() []protocol.HostedConnectorStatus {
	records := s.store.Connectors()
	result := make([]protocol.HostedConnectorStatus, 0, len(records))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, record := range records {
		status := protocol.HostedConnectorStatus{InstallationID: record.InstallationID, Manifest: protocol.SummarizeManifest(record.Manifest), Readiness: protocol.ReadinessOffline}
		if record.Activation != nil {
			observation := record.Activation.Observation
			status.Activation = &observation
		}
		if held(record) {
			status.Readiness, status.Error = protocol.ReadinessUnhealthy, ErrRecoveryRequired.Error()
			if record.Activation.Observation.Error != "" {
				status.Error = record.Activation.Observation.Error
			}
			if len(status.Error) > protocol.MaxHostedStatusErrorBytes {
				status.Error = status.Error[:protocol.MaxHostedStatusErrorBytes]
			}
			result = append(result, status)
			continue
		}
		if child := s.children[record.InstallationID]; child != nil {
			child.mu.RLock()
			status.Readiness, status.Error = child.ready.Readiness, child.ready.Error
			for _, job := range child.active {
				status.ActiveAttempts = append(status.ActiveAttempts, protocol.ActiveAttempt{JobID: job.JobID, AttemptToken: job.AttemptToken})
			}
			child.mu.RUnlock()
			sort.Slice(status.ActiveAttempts, func(i, j int) bool { return status.ActiveAttempts[i].JobID < status.ActiveAttempts[j].JobID })
		} else {
			status.Error = s.failures[record.InstallationID]
			if !runnableConnector(record) {
				status.Readiness = protocol.ReadinessIncompatible
				status.Error = ErrIncompatibleChild.Error()
			}
		}
		if len(status.Error) > protocol.MaxHostedStatusErrorBytes {
			status.Error = status.Error[:protocol.MaxHostedStatusErrorBytes]
		}
		result = append(result, status)
	}
	return result
}

func runnableConnector(record ConnectorRecord) bool {
	return record.Manifest.ProtocolMajor == protocol.Major && validateManifestTarget(record.Manifest) == nil
}

func (c *childProcess) job(token string) (protocol.JobRequest, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	job, ok := c.active[token]
	return job, ok
}
func (c *childProcess) removeJob(token string) (protocol.JobRequest, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	job, ok := c.active[token]
	delete(c.active, token)
	return job, ok
}
func (c *childProcess) setReady(ready protocol.ChildReady) {
	c.mu.Lock()
	c.ready = ready
	c.mu.Unlock()
}
func (c *childProcess) encode(ctx context.Context, envelope protocol.ChildEnvelope) error {
	result := make(chan error, 1)
	go func() { result <- c.encoder.Encode(envelope) }()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		c.closeAndTerminate()
		return ctx.Err()
	}
}
func (c *childProcess) closeAndTerminate() {
	_ = c.input.Close()
	_ = c.terminate()
}

func terminateChild(child *childProcess) error {
	child.stopping.Store(true)
	_ = child.input.Close()
	err := child.terminate()
	ctx, cancel := context.WithTimeout(context.Background(), childStopTimeout)
	defer cancel()
	select {
	case <-child.processDone:
	case <-ctx.Done():
		return errors.Join(ErrProcessCleanupUncertain, ctx.Err(), err)
	}
	select {
	case <-child.outputDone:
	case <-ctx.Done():
		return errors.Join(ErrProcessCleanupUncertain, ctx.Err(), err)
	}
	if err != nil {
		return errors.Join(ErrProcessCleanupUncertain, err)
	}
	return nil
}
func (c *childProcess) finish(err error) {
	if err == nil {
		err = errors.New("connectorhost: connector exited")
	}
	c.finishOnce.Do(func() { c.mu.Lock(); c.err = err; c.mu.Unlock(); close(c.done) })
}
func (c *childProcess) waitError() error { c.mu.RLock(); defer c.mu.RUnlock(); return c.err }

func (s *Supervisor) openLog(id string) (*os.File, error) {
	directory := filepath.Join(s.store.root, "logs")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, id+".log")
	if info, err := os.Stat(path); err == nil && info.Size() > 10<<20 {
		_ = os.Remove(path + ".1")
		if err := os.Rename(path, path+".1"); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}
