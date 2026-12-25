// Command auth0-mock is the entry point for the auth0-mock service.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	stdLog "log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"

	"github.com/sergiught/auth0-mock/api"
	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/clock"
	"github.com/sergiught/auth0-mock/internal/config"
	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/logger"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/router"
	"github.com/sergiught/auth0-mock/internal/seed"
	"github.com/sergiught/auth0-mock/internal/server"
	"github.com/sergiught/auth0-mock/internal/spec"
	"github.com/sergiught/auth0-mock/internal/tlscert"
	"github.com/sergiught/auth0-mock/internal/traffic"
	"github.com/sergiught/auth0-mock/internal/version"
)

func main() {
	os.Exit(exitCode(os.Args[1:], os.Stdout))
}

// exitCode runs the server until SIGINT or SIGTERM and returns the process
// exit code: 0 on a clean exit, 1 when run fails.
func exitCode(args []string, stdout io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, args, stdout); err != nil {
		stdLog.Printf("fatal: %v", err)
		return 1
	}
	return 0
}

// run wires every dependency, starts the listeners, and blocks until ctx is
// cancelled or the orchestrator fails. Returning an error here lets main()
// stop the signal context before exiting non-zero — using log.Fatal /
// os.Exit directly would skip it.
func run(ctx context.Context, args []string, stdout io.Writer) error {
	if exit, err := parseFlags(args, stdout); exit {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	log := logger.New(cfg.LogLevel)
	log.Info().
		Str("version", version.Version).
		Str("commit", version.Commit).
		Str("date", version.Date).
		Msg("auth0-mock starting")
	if remote := cfg.RemoteListeners(); len(remote) > 0 {
		log.Warn().Strs("listeners", remote).Msg("/admin0 can be reached from other machines; it is unauthenticated, so anyone who can reach it can mint tokens")
	}

	// Controllable clock — drives JWT iat/exp, PKCE code TTLs, MFA token
	// TTLs, and bearer exp/nbf validation. Mounted at /admin0/clock so
	// tests can freeze and advance time at runtime.
	clk := clock.NewControlled()

	keys, err := jwks.NewKeySet(jwks.Config{
		Issuer:         cfg.IssuerURL,
		KeyFile:        cfg.SigningKeyFile,
		AccessTokenTTL: cfg.AccessTokenTTL,
		IDTokenTTL:     cfg.IDTokenTTL,
		Leeway:         cfg.TokenLeeway,
		Now:            clk.Now,
	})
	if err != nil {
		return fmt.Errorf("jwks init: %w", err)
	}

	openapiSpec, err := spec.Load(api.ManagementOpenAPIJSON)
	if err != nil {
		return fmt.Errorf("openapi load: %w", err)
	}
	validator, err := spec.NewValidator(openapiSpec)
	if err != nil {
		return fmt.Errorf("spec validator: %w", err)
	}

	store := matches.NewStore()
	claimsStore := claims.NewStore()
	claimMappings := claims.NewMappingStore()
	permsStore := permissions.NewStore()
	pkceStore := pkce.NewStore(pkce.WithNow(clk.Now))
	mfaStore := mfa.NewStore(mfa.WithNow(clk.Now))
	mgmtEngine, mgmtStore := newMgmtStore(cfg.MgmtStore, openapiSpec, validator, clk.Now, log)
	seedMgr, err := loadSeed(cfg.SeedFile, validator, seed.Stores{
		Matches:       store,
		Claims:        claimsStore,
		ClaimMappings: claimMappings,
		Permissions:   permsStore,
		MFA:           mfaStore,
		Mgmt:          mgmtStore,
	}, log)
	if err != nil {
		return err
	}
	trafficLog := traffic.New(cfg.TrafficLogSize)

	handler, err := router.New(router.Deps{
		Log:                          log,
		Store:                        store,
		Claims:                       claimsStore,
		ClaimMappings:                claimMappings,
		Permissions:                  permsStore,
		PKCE:                         pkceStore,
		MFA:                          mfaStore,
		Keys:                         keys,
		Spec:                         openapiSpec,
		Validator:                    validator,
		Clock:                        clk,
		Issuer:                       cfg.IssuerURL,
		DefaultAudience:              cfg.DefaultAudience,
		SpecValidationStrict:         cfg.SpecValidationStrict,
		MaxRequestBodyBytes:          cfg.MaxRequestBodyBytes,
		LogoutAllowedURLs:            cfg.LogoutAllowedURLs,
		AuthorizeAllowedRedirectURIs: cfg.AuthorizeAllowedCallbacks,
		CORSAllowedOrigins:           cfg.CORSAllowedOrigins,
		BearerRequireAudience:        cfg.BearerRequireAudience,
		TokenEndpointStrict:          cfg.TokenEndpointStrict,
		LoginPage:                    cfg.LoginPage,
		SessionTTL:                   cfg.SessionTTL,
		RefreshTokenTTL:              cfg.RefreshTokenTTL,
		MgmtEngine:                   mgmtEngine,
		Mgmt:                         mgmtStore,
		NamespaceMax:                 cfg.NamespaceMax,
		BearerRequireScopes:          cfg.BearerRequireScopes,
		Debug:                        cfg.Debug,
		EventsReplayBuffer:           cfg.EventsReplayBuffer,
		Journal:                      journal.New(cfg.RequestJournalSize),
		Traffic:                      trafficLog,
		EventsReconnectHint:          cfg.EventsReconnectHint,
		Seed:                         seedMgr,
	})
	if err != nil {
		return fmt.Errorf("router init: %w", err)
	}

	timeouts := server.Timeouts{
		ReadHeader: cfg.ReadHeaderTimeout,
		Write:      cfg.WriteTimeout,
		Idle:       cfg.IdleTimeout,
	}
	// "off" is the documented disable sentinel for either listener. The
	// empty string can't be used as a disable signal because caarlos0/env
	// treats an unset-or-empty env var as "use envDefault", which still
	// yields a bind address — so the user-facing knob has to be a real
	// non-empty value.
	servers := []server.Server{}
	if cfg.HTTPAddress != "" && cfg.HTTPAddress != "off" {
		servers = append(servers, server.NewHTTP(cfg.HTTPAddress, handler, timeouts))
		log.Info().Str("addr", cfg.HTTPAddress).Msg("http listener")
	}
	if cfg.HTTPSAddress != "" && cfg.HTTPSAddress != "off" {
		tlsCfg, err := tlscert.Load(cfg.TLS)
		if err != nil {
			return fmt.Errorf("tls init: %w", err)
		}
		servers = append(servers, server.NewHTTPS(cfg.HTTPSAddress, handler, tlsCfg, timeouts))
		log.Info().Str("addr", cfg.HTTPSAddress).Msg("https listener")
	}

	closeOnShutdown(servers, trafficLog)

	orc := server.NewOrchestrator(servers...).WithShutdownTimeout(cfg.ShutdownTimeout)

	watchSeed(ctx, seedMgr)

	if err := orc.Start(ctx); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	log.Info().Msg("shutdown complete")
	return nil
}

// parseFlags parses the command line. The result exit is true when run should return
// err straight away: a flag error, an argument that is not a flag, or -h or
// -version, which print to stdout and succeed.
func parseFlags(args []string, stdout io.Writer) (exit bool, err error) {
	flags := flag.NewFlagSet("auth0-mock", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // The caller reports the error.
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err := io.WriteString(stdout, usage)
			return true, err
		}
		return true, fmt.Errorf("%w (run auth0-mock -h for help)", err)
	}
	if flags.NArg() > 0 {
		return true, fmt.Errorf("unknown argument %q (run auth0-mock -h for help)", flags.Arg(0))
	}
	if *showVersion {
		_, err := fmt.Fprintln(stdout, version.String())
		return true, err
	}
	return false, nil
}

// loadSeed builds the seed manager for SEED_FILE; empty path means no seed.
func loadSeed(path string, v *spec.Validator, st seed.Stores, log zerolog.Logger) (*seed.Manager, error) {
	if path == "" {
		return nil, nil
	}
	return seed.NewManager(path, v, st, log)
}

// closeOnShutdown ends open traffic streams whenever any server starts
// shutting down, since Shutdown does not cancel request contexts.
func closeOnShutdown(servers []server.Server, log *traffic.Log) {
	for _, srv := range servers {
		srv.RegisterOnShutdown(log.Close)
	}
}

// watchSeed reloads the seed file in the background until ctx ends.
func watchSeed(ctx context.Context, m *seed.Manager) {
	if m != nil {
		go m.Watch(ctx, time.Second)
	}
}

// newMgmtStore builds the opt-in Management API store; both results are nil
// when MGMT_STORE is off.
func newMgmtStore(on bool, s *spec.Spec, v *spec.Validator, now func() time.Time, log zerolog.Logger) (*mgmtstore.Engine, *mgmtstore.Store) {
	if !on {
		return nil, nil
	}
	engine := mgmtstore.NewEngine(s, v)
	log.Info().Msg("management store on")
	return engine, engine.NewStore(now).WithLogger(log)
}
