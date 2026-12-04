// certweaver watches Docker container labels and automates the issuance and renewal of
// certificates through the Web Enrollment of a Microsoft AD CS, then imports them into
// Infisical Cert Manager.
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/forgelab-me/certweaver/internal/adcs"
	"github.com/forgelab-me/certweaver/internal/config"
	"github.com/forgelab-me/certweaver/internal/dockerwatch"
	"github.com/forgelab-me/certweaver/internal/infisical"
	"github.com/forgelab-me/certweaver/internal/labels"
	"github.com/forgelab-me/certweaver/internal/reconcile"
	"github.com/forgelab-me/certweaver/internal/stacks"
	"github.com/forgelab-me/certweaver/internal/state"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = "dev"

func main() {
	once := flag.Bool("once", false, "run a single pass then exit (exit code 1 on failure)")
	check := flag.Bool("check", false, "test authentication and the template on the CA without issuing a certificate")
	verbose := flag.Bool("v", false, "with -check: print every step of the authentication exchange (no secrets)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("certweaver", version)
		return
	}

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid configuration:\n"+err.Error())
		os.Exit(2)
	}
	log := newLogger(cfg.LogLevel)
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}

	if *check {
		os.Exit(runCheck(cfg, *verbose))
	}

	var dock *dockerwatch.Client
	if cfg.DockerEnabled {
		if dock, err = dockerwatch.New(cfg.DockerHost); err != nil {
			log.Error("docker", "err", err)
			os.Exit(2)
		}
	}
	st, err := state.Open(cfg.StatePath)
	if err != nil {
		log.Error("state", "err", err)
		os.Exit(2)
	}

	rec := &reconcile.Reconciler{
		State: st, Log: log,
		DefaultTemplate: cfg.ADCSTemplate, DefaultApplication: cfg.InfisicalApplication,
		Domains: cfg.Domains, RenewBefore: cfg.RenewBefore, RetryAfter: cfg.RetryAfter, DryRun: cfg.DryRun,
	}
	if dock != nil {
		rec.Lister = dock
	}
	if cfg.GitRepos != "" {
		src, err := newGitSource(cfg, log)
		if err != nil {
			log.Error("GIT_REPOS", "err", err)
			os.Exit(2)
		}
		rec.Sources = append(rec.Sources, src)
	}
	if len(cfg.Domains) == 0 {
		log.Warn("DOMAINS is empty: names are not deduced from Traefik rules, " +
			"only containers and services with certweaver.enable=true get a certificate")
	}
	if cfg.DryRun {
		log.Warn("DRY_RUN mode: nothing will be issued")
		// The search only reads: with Infisical credentials, the dry-run also tells what would be adopted.
		if cfg.AdoptExisting && cfg.InfisicalClientID != "" && cfg.InfisicalClientSecret != "" {
			rec.Finder = infisical.New(cfg.InfisicalURL, cfg.InfisicalClientID, cfg.InfisicalClientSecret)
		}
	} else {
		pool, err := loadCABundle(cfg.ADCSCABundle)
		if err != nil {
			log.Error("ADCS_CA_BUNDLE", "err", err)
			os.Exit(2)
		}
		rec.Enroller = adcs.New(cfg.ADCSURL, cfg.ADCSUser, cfg.ADCSPassword, cfg.ADCSAuth, pool, nil)
		ic := infisical.New(cfg.InfisicalURL, cfg.InfisicalClientID, cfg.InfisicalClientSecret)
		rec.Importer = ic
		if cfg.AdoptExisting {
			rec.Finder = ic
		}
		if cfg.DeleteReplaced {
			rec.Deleter = ic
		}
		if cfg.InfisicalApplication == "" {
			log.Warn("INFISICAL_APPLICATION_ID is not set: without a certweaver.application label, the import targets no application")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		if err := rec.Run(ctx); err != nil {
			log.Error("pass failed", "err", err)
			os.Exit(1)
		}
		return
	}
	run(ctx, log, dock, rec, cfg)
}

func newGitSource(cfg *config.Config, log *slog.Logger) (*stacks.Source, error) {
	repos, err := stacks.ParseRepos(cfg.GitRepos)
	if err != nil {
		return nil, err
	}
	if err := stacks.ValidatePatterns(cfg.GitComposeFiles); err != nil {
		return nil, err
	}
	return &stacks.Source{
		Files:   cfg.GitComposeFiles,
		Repos:   repos,
		Dir:     cfg.GitDir,
		Syncer:  stacks.GoGit{DefaultKey: []byte(cfg.GitSSHKey), KnownHosts: cfg.GitKnownHosts},
		Options: labels.Options{Domains: cfg.Domains},
		Log:     log,
	}, nil
}

// runCheck tests access to /certsrv (HTTPS, trust, NTLM, enroll permission) without creating a certificate.
func runCheck(cfg *config.Config, verbose bool) int {
	if cfg.ADCSURL == "" || cfg.ADCSUser == "" || cfg.ADCSPassword == "" {
		fmt.Println("FAIL  ADCS_URL, ADCS_USERNAME and ADCS_PASSWORD (or ADCS_PASSWORD_FILE) are required")
		return 2
	}
	pool, err := loadCABundle(cfg.ADCSCABundle)
	if err != nil {
		fmt.Println("FAIL  ADCS_CA_BUNDLE:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fmt.Printf("Connecting to %s as %s ...\n", cfg.ADCSURL, cfg.ADCSUser)
	var trace io.Writer
	if verbose {
		trace = os.Stdout
	}
	res, err := adcs.New(cfg.ADCSURL, cfg.ADCSUser, cfg.ADCSPassword, cfg.ADCSAuth, pool, trace).Check(ctx, cfg.ADCSTemplate)
	if err != nil {
		fmt.Println("FAIL ", err)
		return 1
	}
	fmt.Println("OK    authentication accepted by /certsrv")
	if len(res.Templates) == 0 {
		fmt.Println("??    no template visible on the page (account without Enroll permission, or a different page)")
		return 1
	}
	fmt.Println("Templates offered to this account:")
	for _, t := range res.Templates {
		fmt.Println("  -", t)
	}
	if cfg.ADCSTemplate != "" {
		if !res.TemplateFound {
			fmt.Printf("FAIL  template %q is not offered: missing Enroll permission, or template not published on the CA\n", cfg.ADCSTemplate)
			return 1
		}
		fmt.Printf("OK    template %q is available\n", cfg.ADCSTemplate)
	}
	return 0
}

func run(ctx context.Context, log *slog.Logger, dock *dockerwatch.Client, rec *reconcile.Reconciler, cfg *config.Config) {
	resync := cfg.ResyncInterval
	log.Info("certweaver started", "version", version, "resync", resync,
		"docker", dock != nil, "git_sources", len(rec.Sources))
	trigger := make(chan struct{}, 1)
	poke := func() {
		select {
		case trigger <- struct{}{}:
		default:
		}
	}
	if dock != nil {
		go watch(ctx, log, dock, poke)
	}

	ticker := time.NewTicker(resync)
	defer ticker.Stop()
	var gitTick <-chan time.Time
	if len(rec.Sources) > 0 {
		t := time.NewTicker(cfg.GitPollInterval)
		defer t.Stop()
		gitTick = t.C
	}
	poke() // initial pass

	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			log.Info("stopping")
			return
		case <-trigger:
			// Groups bursts of events (docker compose up starts several containers at once).
			debounce = time.After(3 * time.Second)
		case <-ticker.C:
			poke()
		case <-gitTick: // nil channel when there is no Git source: never selected
			poke()
		case <-debounce:
			debounce = nil
			if err := rec.Run(ctx); err != nil {
				log.Error("pass finished with errors", "err", err)
			}
		}
	}
}

// watch reads the Docker event stream and reconnects with an increasing delay.
func watch(ctx context.Context, log *slog.Logger, dock *dockerwatch.Client, poke func()) {
	backoff := time.Second
	for ctx.Err() == nil {
		poke() // events may have been missed during the outage: full resync
		start := time.Now()
		err := dock.WatchEvents(ctx, poke)
		if ctx.Err() != nil {
			return
		}
		log.Warn("Docker event stream interrupted", "err", err, "reconnecting_in", backoff)
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func loadCABundle(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil // system store
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s does not contain any PEM certificate", path)
	}
	return pool, nil
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}
