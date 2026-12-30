// SPDX-License-Identifier: GPL-3.0-or-later

// Package supervisor is the control plane: it owns the store, the RPC surface
// and the worker set. It never opens an outbound protocol connection.
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/logring"
	"github.com/jonathanvanherpe/sharza/internal/role"
	"github.com/jonathanvanherpe/sharza/internal/rpc"
	"github.com/jonathanvanherpe/sharza/internal/store"
	"github.com/jonathanvanherpe/sharza/internal/version"
)

// Service implements the supervisor's RPC methods over a Store.
type Service struct {
	st store.Store

	// sup is nil until AttachSupervisor, which the daemon calls once it has
	// a worker set. It is read by every status poll, so it is an atomic
	// pointer rather than a guard.
	sup atomic.Pointer[Supervisor]
	// logs is nil until AttachLogs; logsTail then returns an empty list.
	logs *logring.Ring

	startedAt time.Time

	// jobMu serialises every job read-modify-write. A worker's progress
	// report and a user's pause both read the job, decide, then write it;
	// without this, a "running" report could overwrite a "paused" state.
	jobMu sync.Mutex

	mu      sync.RWMutex
	workers map[role.Role]WorkerStatus
}

// WorkerStatus is one worker's last known state, as reported over RPC.
type WorkerStatus struct {
	Role      role.Role `json:"role"`
	PID       int       `json:"pid"`
	Alive     bool      `json:"alive"`
	Paused    bool      `json:"paused"`
	StartedAt time.Time `json:"started_at"`
	Rests     int       `json:"rests"`
}

// New builds a Service and registers its methods on d.
func New(st store.Store, d *rpc.Dispatcher) *Service {
	s := &Service{
		st:        st,
		startedAt: time.Now(),
		workers:   map[role.Role]WorkerStatus{},
	}
	for _, r := range role.WorkerRoles() {
		s.workers[r] = WorkerStatus{Role: r}
	}
	s.register(d)
	return s
}

func (s *Service) register(d *rpc.Dispatcher) {
	d.Register(rpc.MethodStatus, s.status)
	d.Register(rpc.MethodRoles, s.roles)
	d.Register(rpc.MethodJobsList, s.jobsList)
	d.Register(rpc.MethodJobsAdd, s.jobsAdd)
	d.Register(rpc.MethodJobsPause, s.jobsPause)
	d.Register(rpc.MethodJobsResume, s.jobsResume)
	d.Register(rpc.MethodJobsRemove, s.jobsRemove)
	d.Register(rpc.MethodJobsReport, s.jobsReport)
	d.Register(rpc.MethodRolesPause, s.rolesPause)
	d.Register(rpc.MethodRolesResume, s.rolesResume)
	d.Register(rpc.MethodLogsTail, s.logsTail)
}

// AttachSupervisor binds the worker set the daemon started, so status can
// report pause state and rolesPause/rolesResume have something to act on.
// It must be called before the RPC server starts serving.
func (s *Service) AttachSupervisor(sup *Supervisor) {
	s.sup.Store(sup)
}

// AttachLogs binds the log ring the daemon writes to, so the UI can tail it.
func (s *Service) AttachLogs(logs *logring.Ring) {
	s.logs = logs
}

// StatusParams is the (empty) parameter set for sharza.status.
type StatusParams struct{}

// Status is the reply to sharza.status.
type Status struct {
	Version       string         `json:"version"`
	Commit        string         `json:"commit"`
	Role          role.Role      `json:"role"`
	PID           int            `json:"pid"`
	StartedAt     time.Time      `json:"started_at"`
	UptimeSeconds float64        `json:"uptime_seconds"`
	SchemaVersion int            `json:"schema_version"`
	Workers       []WorkerStatus `json:"workers"`
	Jobs          int            `json:"jobs"`
}

func (s *Service) status(context.Context, json.RawMessage) (any, error) {
	schema, err := s.st.SchemaVersion()
	if err != nil {
		return nil, fmt.Errorf("schema version: %w", err)
	}
	jobs, err := s.st.Jobs()
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	return Status{
		Version:       version.Version,
		Commit:        version.Commit,
		Role:          role.Supervisor,
		PID:           selfPID(),
		StartedAt:     s.startedAt,
		UptimeSeconds: time.Since(s.startedAt).Seconds(),
		SchemaVersion: schema,
		Workers:       s.workerSnapshot(),
		Jobs:          len(jobs),
	}, nil
}

// RolesReply advertises which roles this build supports.
type RolesReply struct {
	Available []role.Role `json:"available"`
	Workers   []role.Role `json:"workers"`
}

func (s *Service) roles(context.Context, json.RawMessage) (any, error) {
	return RolesReply{Available: role.All(), Workers: role.WorkerRoles()}, nil
}

// JobView is a job as reported to clients. It embeds the stored job, so every
// stored field is unchanged, and adds the supervisor's verification decision
// so that clients never reclassify a job themselves.
type JobView struct {
	store.Job
	// Verification is "verified" or "unverified", from verify.go. Unlike the
	// embedded Verified flag, it is re-derived from the sources on every list.
	Verification string `json:"verification"`
}

func (s *Service) jobsList(context.Context, json.RawMessage) (any, error) {
	jobs, err := s.st.Jobs()
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	views := make([]JobView, 0, len(jobs))
	for _, j := range jobs {
		views = append(views, JobView{Job: j, Verification: verificationOf(j)})
	}
	return views, nil
}

// AddJobParams is the parameter set for sharza.jobs.add.
type AddJobParams struct {
	// ID is optional; the supervisor generates one when empty. Clients pass
	// it to make an add idempotent across a retry.
	ID   string   `json:"id"`
	Name string   `json:"name"`
	Size int64    `json:"size"`
	URIs []string `json:"uris"`
	// Verified must be false for any source without a content hash, such
	// as Gnutella. The client may request it, but the supervisor decides
	// what is stored, because getting this wrong is a data-integrity claim.
	Verified bool `json:"verified"`
}

// AddJobReply is the reply to sharza.jobs.add.
type AddJobReply struct {
	Job store.Job `json:"job"`
}

func (s *Service) jobsAdd(_ context.Context, params json.RawMessage) (any, error) {
	var p AddJobParams
	if err := decodeParams(params, &p); err != nil {
		return nil, err
	}
	if len(p.URIs) == 0 {
		return nil, rpc.Errorf(rpc.CodeInvalidParams, "at least one uri is required")
	}
	if p.Size < 0 {
		return nil, rpc.Errorf(rpc.CodeInvalidParams, "size must not be negative")
	}

	id := p.ID
	if id == "" {
		id = NewJobID()
	}
	if p.Name == "" {
		p.Name = id
	}

	// A client may request verification, but the supervisor decides what is
	// stored. Without a content hash there is nothing to verify against, so
	// a client-supplied "verified" flag is ignored rather than trusted:
	// getting this wrong is a data-integrity claim made to the user.
	verified := allSourcesHashed(p.URIs)

	j := store.Job{
		ID:       id,
		Name:     p.Name,
		State:    store.StateQueued,
		Size:     p.Size,
		URIs:     p.URIs,
		Verified: verified,
	}
	s.jobMu.Lock()
	err := s.st.AddJob(j)
	s.jobMu.Unlock()
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			return nil, rpc.Errorf(rpc.CodeFailedPrecond, "job %s already exists", id)
		}
		return nil, fmt.Errorf("add job: %w", err)
	}
	return AddJobReply{Job: j}, nil
}

type jobIDParams struct {
	ID string `json:"id"`
}

func (s *Service) jobsPause(_ context.Context, params json.RawMessage) (any, error) {
	return s.setState(params, store.StatePaused)
}

func (s *Service) jobsResume(_ context.Context, params json.RawMessage) (any, error) {
	return s.setState(params, store.StateQueued)
}

// JobReply is the reply to a single-job mutation.
type JobReply struct {
	Job store.Job `json:"job"`
}

func (s *Service) setState(params json.RawMessage, want store.State) (any, error) {
	var p jobIDParams
	if err := decodeParams(params, &p); err != nil {
		return nil, err
	}
	if p.ID == "" {
		return nil, rpc.Errorf(rpc.CodeInvalidParams, "id is required")
	}
	s.jobMu.Lock()
	defer s.jobMu.Unlock()

	j, err := s.st.Job(p.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, rpc.Errorf(rpc.CodeFailedPrecond, "no such job %s", p.ID)
		}
		return nil, fmt.Errorf("get job: %w", err)
	}

	// Pausing a finished job is a client bug, not a race worth papering
	// over: the job can never resume, so the call must say so.
	if j.State.Terminal() {
		return nil, rpc.Errorf(rpc.CodeFailedPrecond,
			"job %s is %s and cannot change state", j.ID, j.State)
	}

	j.State = want
	if err := s.st.UpdateJob(j); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, rpc.Errorf(rpc.CodeFailedPrecond, "no such job %s", p.ID)
		}
		return nil, fmt.Errorf("update job: %w", err)
	}
	return JobReply{Job: j}, nil
}

func (s *Service) jobsRemove(_ context.Context, params json.RawMessage) (any, error) {
	var p jobIDParams
	if err := decodeParams(params, &p); err != nil {
		return nil, err
	}
	if p.ID == "" {
		return nil, rpc.Errorf(rpc.CodeInvalidParams, "id is required")
	}
	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	if err := s.st.RemoveJob(p.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, rpc.Errorf(rpc.CodeFailedPrecond, "no such job %s", p.ID)
		}
		return nil, fmt.Errorf("remove job: %w", err)
	}
	return JobReply{Job: store.Job{ID: p.ID, State: store.StateRemoved}}, nil
}

// JobReportParams is the parameter set for sharza.jobs.report, sent by a
// worker. Size is optional: a worker that learns the file size from the
// hit it downloads can supply it for a job added without one.
type JobReportParams struct {
	ID       string      `json:"id"`
	State    store.State `json:"state"`
	Complete int64       `json:"complete"`
	Size     int64       `json:"size"`
	Error    string      `json:"error"`
}

// jobsReport applies a worker's progress report. Only the supervisor writes
// the store, so the worker's claim is checked here before it is stored:
// a report may only move a queued or running job, so a pause or remove made
// by a user is never undone by a late report, and "completed" must mean the
// whole file.
func (s *Service) jobsReport(_ context.Context, params json.RawMessage) (any, error) {
	var p JobReportParams
	if err := decodeParams(params, &p); err != nil {
		return nil, err
	}
	if p.ID == "" {
		return nil, rpc.Errorf(rpc.CodeInvalidParams, "id is required")
	}
	switch p.State {
	case store.StateRunning, store.StateCompleted, store.StateFailed:
	default:
		return nil, rpc.Errorf(rpc.CodeInvalidParams,
			"a worker may report state running, completed or failed, not %q", p.State)
	}
	if p.Complete < 0 || p.Size < 0 {
		return nil, rpc.Errorf(rpc.CodeInvalidParams, "complete and size must not be negative")
	}

	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	j, err := s.st.Job(p.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, rpc.Errorf(rpc.CodeFailedPrecond, "no such job %s", p.ID)
		}
		return nil, fmt.Errorf("get job: %w", err)
	}
	if j.State != store.StateQueued && j.State != store.StateRunning {
		return nil, rpc.Errorf(rpc.CodeFailedPrecond,
			"job %s is %s; a worker report cannot change it", j.ID, j.State)
	}
	if j.Size == 0 && p.Size > 0 {
		j.Size = p.Size
	}
	if p.State == store.StateCompleted {
		if j.Size == 0 || p.Complete != j.Size {
			return nil, rpc.Errorf(rpc.CodeInvalidParams,
				"job %s cannot complete at %d of %d bytes", j.ID, p.Complete, j.Size)
		}
	}
	j.State = p.State
	j.Complete = p.Complete
	j.Error = p.Error
	if err := s.st.UpdateJob(j); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, rpc.Errorf(rpc.CodeFailedPrecond, "no such job %s", p.ID)
		}
		return nil, fmt.Errorf("update job: %w", err)
	}
	return JobReply{Job: j}, nil
}

// RoleParam is the parameter set for sharza.roles.pause and sharza.roles.resume.
type RoleParam struct {
	Role role.Role `json:"role"`
}

// RoleReply reports the role's state after a pause/resume.
type RoleReply struct {
	Role   role.Role `json:"role"`
	Paused bool      `json:"paused"`
}

// ErrNoSupervisor is returned when a roles method is called while nothing is
// managing the worker processes (it is that state rather than an error code
// because the service is perfectly healthy without a supervisor).
var ErrNoSupervisor = errors.New("supervisor not managing workers")

func (s *Service) rolesPause(_ context.Context, params json.RawMessage) (any, error) {
	sup := s.sup.Load()
	if sup == nil {
		return nil, rpc.Errorf(rpc.CodeFailedPrecond, "%v", ErrNoSupervisor)
	}
	var p RoleParam
	if err := decodeParams(params, &p); err != nil {
		return nil, err
	}
	if err := sup.PauseRole(p.Role); err != nil {
		if errors.Is(err, ErrUnknownRole) {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "%v", err)
		}
		return nil, fmt.Errorf("pause %s: %w", p.Role, err)
	}
	return RoleReply{Role: p.Role, Paused: true}, nil
}

func (s *Service) rolesResume(ctx context.Context, params json.RawMessage) (any, error) {
	sup := s.sup.Load()
	if sup == nil {
		return nil, rpc.Errorf(rpc.CodeFailedPrecond, "%v", ErrNoSupervisor)
	}
	var p RoleParam
	if err := decodeParams(params, &p); err != nil {
		return nil, err
	}
	if err := sup.ResumeRole(ctx, p.Role); err != nil {
		if errors.Is(err, ErrUnknownRole) {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "%v", err)
		}
		return nil, fmt.Errorf("resume %s: %w", p.Role, err)
	}
	return RoleReply{Role: p.Role, Paused: sup.IsRolePaused(p.Role)}, nil
}

// LogsTailParams is the parameter set for sharza.logs.tail. A zero Limit
// means the default (200 lines).
type LogsTailParams struct {
	Limit int `json:"limit,omitempty"`
}

// LogsTailReply is the reply to sharza.logs.tail.
type LogsTailReply struct {
	Lines []string `json:"lines"`
}

func (s *Service) logsTail(_ context.Context, params json.RawMessage) (any, error) {
	var p LogsTailParams
	if err := decodeParams(params, &p); err != nil {
		return nil, err
	}
	limit := p.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	if s.logs == nil {
		return LogsTailReply{}, nil
	}
	return LogsTailReply{Lines: s.logs.Lines(limit)}, nil
}

// ReportWorker records a worker's observed state. Only the supervisor calls it.
//
// A role this build does not know about is ignored: a stale report from a
// downgraded or renamed role must not appear in the advertised worker set,
// or clients will try to supervise a worker that no longer exists.
func (s *Service) ReportWorker(r role.Role, pid int, alive bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.workers[r]; !known {
		return
	}
	w := s.workers[r]
	w.Role = r
	if alive && !w.Alive {
		w.StartedAt = time.Now()
	}
	if !alive && w.Alive {
		w.Rests++
	}
	w.PID = pid
	w.Alive = alive
	s.workers[r] = w
}

// ReportAllWorkersDown marks every worker as not alive. Used when the
// supervisor runs without spawning them, so the UI says "not running" rather
// than showing a blank that reads as "unknown".
func (s *Service) ReportAllWorkersDown() {
	for _, r := range role.WorkerRoles() {
		s.ReportWorker(r, 0, false)
	}
}

func (s *Service) workerSnapshot() []WorkerStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sup := s.sup.Load()
	out := make([]WorkerStatus, 0, len(s.workers))
	for r, w := range s.workers {
		w.Paused = sup != nil && sup.IsRolePaused(r)
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Role < out[j].Role })
	return out
}

func decodeParams[T any](params json.RawMessage, out *T) error {
	if len(params) == 0 {
		return rpc.Errorf(rpc.CodeInvalidParams, "params are required")
	}
	if err := json.Unmarshal(params, out); err != nil {
		return rpc.Errorf(rpc.CodeInvalidParams, "invalid params: %v", err)
	}
	return nil
}
