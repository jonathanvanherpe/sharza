// SPDX-License-Identifier: GPL-3.0-or-later

// Package jobfeed hands stored Gnutella jobs to the Gnutella engine.
//
// The supervisor owns the store and never opens a protocol connection, so
// the worker pulls its work. It lists jobs over RPC, makes each job's
// Gnutella source reachable, searches the peers for the file the job names,
// and downloads the matching hit with the Downloader the gtk-gnutella oracle
// already proves. Every state change goes back to the supervisor as a report,
// which the supervisor validates before it is stored. The worker keeps no
// job state of its own: the store is the only record.
//
// A job fed this way is whole-file and carries no content hash, so its bytes
// are not verified. The feed does not decide that. The supervisor derives the
// verification state from the job's URIs when it reports the job.
package jobfeed

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/engine/gnutella"
	"github.com/jonathanvanherpe/sharza/internal/rpc"
)

// Job states as the supervisor reports them. The feed only acts on queued and
// running jobs; anything else is left alone. The strings match store.State,
// which this package does not import so that it never reaches the store.
const (
	stateQueued    = "queued"
	stateRunning   = "running"
	stateCompleted = "completed"
	stateFailed    = "failed"
)

// scheme is the URI scheme of a Gnutella source, as the supervisor stores it.
const scheme = "gnutella://"

// defaultGnutellaPort is used when a gnutella:// URI omits the port.
const defaultGnutellaPort = "6346"

// DefaultInterval is the pause between job-list polls, and between searches
// for a file no peer has answered for yet.
const DefaultInterval = 30 * time.Second

// Job is the part of a stored job the feed needs, as sharza.jobs.list reports
// it. Unknown fields in the reply are ignored.
type Job struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	State    string   `json:"state"`
	Size     int64    `json:"size"`
	Complete int64    `json:"complete"`
	URIs     []string `json:"uris"`
}

// Report is a worker's claim about one job's transfer. The supervisor checks
// it before storing it; see sharza.jobs.report.
type Report struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	Complete int64  `json:"complete"`
	Size     int64  `json:"size"`
	Error    string `json:"error,omitempty"`
}

// Control is the feed's view of the supervisor. Production uses RPCControl;
// tests may supply any implementation.
type Control interface {
	Jobs(ctx context.Context) ([]Job, error)
	Report(ctx context.Context, r Report) error
}

// Source is the part of the Gnutella engine the feed uses. *gnutella.Engine
// satisfies it.
type Source interface {
	Ready() <-chan struct{}
	AddPeer(ctx context.Context, addr string) error
	Search(text string) ([]gnutella.QueryHit, error)
	Downloader(qh gnutella.QueryHit, hit gnutella.FileHit) *gnutella.Downloader
}

// Config tunes Run.
type Config struct {
	// DownloadDir is where completed files are written, as the Downloader
	// names them. A partial file here is resumed, not restarted.
	DownloadDir string

	// Interval is the job-list poll period and the wait between searches.
	// Zero means DefaultInterval. The g2 worker sets it from the
	// SHARZA_JOBFEED_INTERVAL environment variable, which the lifecycle
	// oracle uses; production leaves that unset.
	Interval time.Duration

	// Logf receives feed log lines. Nil logs to stderr.
	Logf func(format string, args ...any)
}

// Run feeds queued Gnutella jobs to src until ctx ends. It waits for the
// engine to be ready, then polls the job list. A job whose state turns to
// paused or removed has its transfer cancelled. The partial file is kept, so
// a resume continues from it. Run returns nil on a clean stop.
func Run(ctx context.Context, ctl Control, src Source, cfg Config) error {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Logf == nil {
		cfg.Logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "sharzad: jobfeed: "+format+"\n", args...)
		}
	}

	select {
	case <-src.Ready():
	case <-ctx.Done():
		return nil
	}

	f := &feed{ctl: ctl, src: src, cfg: cfg, active: map[string]context.CancelFunc{}}
	for {
		f.poll(ctx)
		select {
		case <-ctx.Done():
			f.wg.Wait()
			return nil
		case <-time.After(cfg.Interval):
		}
	}
}

type feed struct {
	ctl Control
	src Source
	cfg Config

	mu     sync.Mutex
	active map[string]context.CancelFunc // job id -> cancel of its transfer
	wg     sync.WaitGroup
}

func (f *feed) logf(format string, args ...any) { f.cfg.Logf(format, args...) }

// poll starts a transfer for each eligible job that has none, and cancels the
// transfer of any job that is no longer eligible.
func (f *feed) poll(ctx context.Context) {
	jobs, err := f.ctl.Jobs(ctx)
	if err != nil {
		if ctx.Err() == nil {
			f.logf("list jobs: %v", err)
		}
		return
	}

	wanted := make(map[string]bool, len(jobs))
	for _, j := range jobs {
		if !eligible(j) {
			continue
		}
		wanted[j.ID] = true
		f.mu.Lock()
		_, running := f.active[j.ID]
		if !running {
			tctx, cancel := context.WithCancel(ctx)
			f.active[j.ID] = cancel
			f.wg.Add(1)
			go func(j Job, tctx context.Context) {
				defer f.wg.Done()
				defer f.forget(j.ID)
				f.transfer(tctx, j)
			}(j, tctx)
		}
		f.mu.Unlock()
	}

	f.mu.Lock()
	for id, cancel := range f.active {
		if !wanted[id] {
			cancel()
		}
	}
	f.mu.Unlock()
}

// forget drops a finished transfer from the active set and releases its
// context.
func (f *feed) forget(id string) {
	f.mu.Lock()
	cancel := f.active[id]
	delete(f.active, id)
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// eligible reports whether a job should be fed: it is waiting or was running
// when the worker last stopped, and it names a Gnutella source. Paused and
// terminal jobs are never fed.
func eligible(j Job) bool {
	if j.State != stateQueued && j.State != stateRunning {
		return false
	}
	for _, u := range j.URIs {
		if isGnutellaURI(u) {
			return true
		}
	}
	return false
}

func isGnutellaURI(u string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), scheme)
}

// transfer runs one job from search to completion. It returns without
// reporting when ctx is cancelled, because a cancel means the user paused or
// removed the job, and the supervisor has already recorded that.
func (f *feed) transfer(ctx context.Context, j Job) {
	src, err := parseSource(j.URIs)
	if err != nil {
		f.fail(ctx, j, err.Error())
		return
	}
	for _, a := range src.addrs {
		if err := f.src.AddPeer(ctx, a); err != nil {
			f.logf("job %s: dial %s: %v", j.ID, a, err)
		}
	}

	qh, hit, ok := f.findHit(ctx, src.name, j.Size)
	if !ok {
		return
	}
	if err := f.ctl.Report(ctx, Report{ID: j.ID, State: stateRunning, Size: int64(hit.FileSize)}); err != nil {
		f.logf("job %s: report running: %v", j.ID, err)
		return
	}
	f.logf("job %s: downloading %s (%d bytes) from %s", j.ID, hit.FileName,
		hit.FileSize, qh.Source())

	res, err := f.src.Downloader(qh, hit).Fetch(ctx, f.cfg.DownloadDir)
	if ctx.Err() != nil {
		// Paused or removed. The partial file stays for a later resume.
		return
	}
	if err != nil {
		f.fail(ctx, j, err.Error())
		return
	}
	size := int64(hit.FileSize)
	if err := f.ctl.Report(ctx, Report{ID: j.ID, State: stateCompleted, Complete: size, Size: size}); err != nil {
		f.logf("job %s: report completed: %v", j.ID, err)
		return
	}
	f.logf("job %s: completed %s (%d bytes received this run)", j.ID, res.Path, res.Bytes)
}

// findHit searches until a peer offers the named file at the expected size,
// or ctx ends. A search that finds nothing is retried after Interval, which is
// what lets a job wait for a peer that has not connected yet.
func (f *feed) findHit(ctx context.Context, name string, size int64) (gnutella.QueryHit, gnutella.FileHit, bool) {
	for {
		hits, err := f.src.Search(name)
		if err != nil && ctx.Err() == nil {
			f.logf("search %q: %v", name, err)
		}
		if qh, h, ok := matchHit(hits, name, size); ok {
			return qh, h, true
		}
		select {
		case <-ctx.Done():
			return gnutella.QueryHit{}, gnutella.FileHit{}, false
		case <-time.After(f.cfg.Interval):
		}
	}
}

// matchHit picks the first file hit whose name is exactly name, and whose size
// is the job's size when the job has one. A job with no size takes the first
// matching name. That is the only identity Gnutella offers, so the result is
// whole-file and unverified.
func matchHit(hits []gnutella.QueryHit, name string, size int64) (gnutella.QueryHit, gnutella.FileHit, bool) {
	for _, qh := range hits {
		for _, h := range qh.Hits {
			if h.FileName != name {
				continue
			}
			if size > 0 && int64(h.FileSize) != size {
				continue
			}
			return qh, h, true
		}
	}
	return gnutella.QueryHit{}, gnutella.FileHit{}, false
}

// fail reports a job as failed. Failed is terminal, so the user has to add the
// job again to retry it.
func (f *feed) fail(ctx context.Context, j Job, msg string) {
	f.logf("job %s: failed: %s", j.ID, msg)
	if err := f.ctl.Report(ctx, Report{ID: j.ID, State: stateFailed, Error: msg}); err != nil && ctx.Err() == nil {
		f.logf("job %s: report failed: %v", j.ID, err)
	}
}

// sourceSpec is what a job's gnutella:// URIs say: the addresses to dial and
// the one file name to search for.
type sourceSpec struct {
	addrs []string
	name  string
}

// parseSource reads the gnutella:// URIs of a job. Every URI names one file,
// and all of them must name the same file, because the feed searches once for
// that name. A URI with no port is dialled on the Gnutella default.
func parseSource(uris []string) (sourceSpec, error) {
	var s sourceSpec
	for _, raw := range uris {
		if !isGnutellaURI(raw) {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return sourceSpec{}, fmt.Errorf("bad gnutella uri %q: %v", raw, err)
		}
		if u.Hostname() == "" {
			return sourceSpec{}, fmt.Errorf("gnutella uri %q has no host", raw)
		}
		port := u.Port()
		if port == "" {
			port = defaultGnutellaPort
		}
		s.addrs = append(s.addrs, net.JoinHostPort(u.Hostname(), port))

		name := strings.TrimPrefix(u.Path, "/")
		if name == "" || strings.Contains(name, "/") {
			return sourceSpec{}, fmt.Errorf("gnutella uri %q must name one file", raw)
		}
		if s.name == "" {
			s.name = name
		} else if s.name != name {
			return sourceSpec{}, fmt.Errorf("gnutella uris name different files: %q and %q", s.name, name)
		}
	}
	if len(s.addrs) == 0 {
		return sourceSpec{}, errors.New("job has no gnutella source")
	}
	return s, nil
}

// RPCControl is a Control backed by the supervisor's control socket. It
// dials on first use and redials after any error, so a supervisor restart
// does not strand the worker with a dead connection.
type RPCControl struct {
	path string

	mu     sync.Mutex // serialises calls: a rpc.Client is one connection
	client *rpc.Client
}

// NewRPCControl returns a Control for the socket at path. It does not dial.
func NewRPCControl(path string) *RPCControl {
	return &RPCControl{path: path}
}

// Jobs lists the supervisor's jobs.
func (c *RPCControl) Jobs(ctx context.Context) ([]Job, error) {
	var jobs []Job
	if err := c.call(ctx, rpc.MethodJobsList, nil, &jobs); err != nil {
		return nil, err
	}
	return jobs, nil
}

// Report sends one progress report to the supervisor.
func (c *RPCControl) Report(ctx context.Context, r Report) error {
	return c.call(ctx, rpc.MethodJobsReport, r, nil)
}

// Close drops the connection, if one is open.
func (c *RPCControl) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		return nil
	}
	err := c.client.Close()
	c.client = nil
	return err
}

func (c *RPCControl) call(ctx context.Context, method string, params, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		cl, err := rpc.Dial(c.path, 5*time.Second)
		if err != nil {
			return err
		}
		c.client = cl
	}
	if err := c.client.Call(ctx, method, params, out); err != nil {
		// Any error may leave the stream in an unknown position, so the next
		// call starts from a fresh connection.
		_ = c.client.Close()
		c.client = nil
		return err
	}
	return nil
}
