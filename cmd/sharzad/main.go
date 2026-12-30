// SPDX-License-Identifier: GPL-3.0-or-later

// Command sharzad is the Sharza daemon. One binary, several roles:
//
//	sharzad --role=supervisor   control plane, RPC endpoint, store, web UI
//	sharzad --role=bt           BitTorrent worker
//	sharzad --role=ed2k         eDonkey2000 worker
//	sharzad --role=g2           Gnutella/Gnutella2 worker
//
// Workers are spawned by the supervisor and never run standalone in normal
// operation. The supervisor binds the control socket; workers talk to it over
// the same RPC surface and hold no authoritative state.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/config"
	"github.com/jonathanvanherpe/sharza/internal/engine/ed2k"
	"github.com/jonathanvanherpe/sharza/internal/engine/gnutella"
	"github.com/jonathanvanherpe/sharza/internal/jobfeed"
	"github.com/jonathanvanherpe/sharza/internal/logring"
	"github.com/jonathanvanherpe/sharza/internal/role"
	"github.com/jonathanvanherpe/sharza/internal/rpc"
	"github.com/jonathanvanherpe/sharza/internal/store"
	"github.com/jonathanvanherpe/sharza/internal/supervisor"
	"github.com/jonathanvanherpe/sharza/internal/version"
	"github.com/jonathanvanherpe/sharza/internal/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "sharzad: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		roleFlag  = flag.String("role", string(role.Supervisor), "process role")
		cfgFlag   = flag.String("config", "", "path to the config file")
		verFlag   = flag.Bool("version", false, "print version and exit")
		noWorkers = flag.Bool("no-workers", false, "run the supervisor without spawning workers")
	)
	flag.Parse()

	if *verFlag {
		fmt.Printf("sharzad %s (%s)\n", version.Version, version.Commit)
		return nil
	}

	r, err := role.Parse(*roleFlag)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch {
	case r == role.Supervisor:
		return runSupervisor(ctx, *cfgFlag, *noWorkers)
	case role.IsWorker(r):
		return runWorker(ctx, r, *cfgFlag)
	default:
		return fmt.Errorf("unhandled role %q", r)
	}
}

func runSupervisor(ctx context.Context, cfgPath string, noWorkers bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	st, err := store.Open(store.FileStoreOptions{Path: cfg.StatePath()})
	if err != nil {
		return err
	}
	defer st.Close()

	disp := rpc.NewDispatcher()
	svc := supervisor.New(st, disp)

	srv := rpc.NewServer(disp, cfg.SocketPath)
	if err := srv.Listen(); err != nil {
		return err
	}
	defer srv.Close()

	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.Serve(ctx) }()

	// The log ring is what the web UI tails. Everything the supervisor
	// knows about goes through it: worker output, its own startup and
	// shutdown lines, and the expose warning.
	ring := logring.New(1000)
	logOut := io.MultiWriter(os.Stderr, ring)

	var sup *supervisor.Supervisor
	if !noWorkers {
		// os.Executable, not os.Args[0]: a worker spawned under a bare
		// name is resolved through PATH, and the daemon is routinely
		// started as "sharzad" from systemd with no useful PATH.
		self, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate own executable to spawn workers: %w", err)
		}
		sup, err = supervisor.StartWorkers(ctx, cfg, svc.ReportWorker, self, logOut)
		if err != nil {
			return fmt.Errorf("start workers: %w", err)
		}
		defer sup.Stop()
		svc.AttachSupervisor(sup)
	} else {
		svc.ReportAllWorkersDown()
	}
	svc.AttachLogs(ring)

	httpSrv, err := web.Serve(ctx, cfg.WebListen, cfg.SocketPath)
	if err != nil {
		return err
	}
	defer httpSrv.Close()

	fmt.Fprintf(logOut,
		"sharzad: supervisor pid=%d socket=%s web=%s state=%s schema=%d workers=%v\n",
		os.Getpid(), cfg.SocketPath, cfg.WebListen, cfg.StatePath(),
		mustSchemaVersion(st), cfg.WorkerRoles)
	if cfg.ExposeWeb {
		fmt.Fprintf(logOut,
			"sharzad: WARNING: web UI exposed on %s (web_expose): the P0 UI has no authentication, "+
				"anyone who can reach this address can control the daemon\n", cfg.WebListen)
	}

	select {
	case <-ctx.Done():
		fmt.Fprintln(logOut, "sharzad: shutting down")
		return nil
	case err := <-srvErr:
		return err
	}
}

func runWorker(ctx context.Context, r role.Role, cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	// A worker is useless without the control plane, and must not linger
	// as a zombie that looks healthy to the user. Give up quickly and let
	// the supervisor restart us instead.
	if err := awaitSupervisor(ctx, cfg); err != nil {
		return fmt.Errorf("%s worker: %w", r, err)
	}

	fmt.Fprintf(os.Stderr, "sharzad: %s worker pid=%d\n", r, os.Getpid())
	if err := runWorkerRole(ctx, r, cfg); err != nil {
		return fmt.Errorf("%s worker: %w", r, err)
	}
	fmt.Fprintf(os.Stderr, "sharzad: %s worker stopped\n", r)
	return nil
}

// runWorkerRole runs the network engine for a worker role. Roles without
// an engine idles until the context ends: alive and quiet is exactly
// what the supervisor expects of an enabled-but-unimplemented role.
func runWorkerRole(ctx context.Context, r role.Role, cfg *config.Config) error {
	switch r {
	case role.G2:
		if !cfg.GnutellaEnabled {
			fmt.Fprintln(os.Stderr, "sharzad: gnutella disabled")
			<-ctx.Done()
			return nil
		}
		eng := gnutella.New()
		go runJobFeed(ctx, cfg, eng)
		return eng.Run(ctx, gnutella.Options{
			Listen:   cfg.GnutellaListen,
			Peers:    cfg.GnutellaPeers,
			Caches:   cfg.GnutellaCaches,
			KHLHosts: cfg.GnutellaKHLHosts,
		})
	case role.ED2K:
		if len(cfg.Ed2kServers) == 0 {
			fmt.Fprintln(os.Stderr, "sharzad: ed2k disabled")
			<-ctx.Done()
			return nil
		}
		return ed2k.New().Run(ctx, ed2k.Options{
			Servers: cfg.Ed2kServers,
		})
	default:
		<-ctx.Done()
		return nil
	}
}

// runJobFeed hands the stored Gnutella jobs to eng. It runs beside the engine
// and ends with the context. The supervisor keeps the store; this worker only
// reads jobs and reports their progress back over RPC.
func runJobFeed(ctx context.Context, cfg *config.Config, eng *gnutella.Engine) {
	ctl := jobfeed.NewRPCControl(cfg.SocketPath)
	defer ctl.Close()
	jc := jobfeed.Config{DownloadDir: cfg.DownloadDir, Interval: jobFeedInterval()}
	if err := jobfeed.Run(ctx, ctl, eng, jc); err != nil {
		fmt.Fprintf(os.Stderr, "sharzad: job feed: %v\n", err)
	}
}

// jobFeedIntervalEnv overrides the job feed's poll interval. The lifecycle
// oracle sets it so a pause is seen within one short poll rather than one
// 30 s poll. Production leaves it unset and gets jobfeed.DefaultInterval.
const jobFeedIntervalEnv = "SHARZA_JOBFEED_INTERVAL"

// jobFeedInterval returns the override from jobFeedIntervalEnv, or zero for
// the default. A value that is not a positive duration is logged and ignored,
// so a typo cannot turn the feed into a busy loop.
func jobFeedInterval() time.Duration {
	v := strings.TrimSpace(os.Getenv(jobFeedIntervalEnv))
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		fmt.Fprintf(os.Stderr, "sharzad: ignoring %s=%q: want a positive duration\n", jobFeedIntervalEnv, v)
		return 0
	}
	fmt.Fprintf(os.Stderr, "sharzad: job feed poll interval %s (from %s)\n", d, jobFeedIntervalEnv)
	return d
}

func awaitSupervisor(ctx context.Context, cfg *config.Config) error {
	const (
		interval = 250 * time.Millisecond
		timeout  = 30 * time.Second
	)
	deadline := time.Now().Add(timeout)
	for {
		c, err := rpc.Dial(cfg.SocketPath, interval)
		if err == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("supervisor socket %s unreachable after %s: %w",
				cfg.SocketPath, timeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func mustSchemaVersion(st store.Store) int {
	v, err := st.SchemaVersion()
	if err != nil {
		return -1
	}
	return v
}
