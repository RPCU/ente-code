// Package cmd implements the ente-code command line: `serve` (the default)
// and `version`.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RPCU/ente-code/internal/auth"
	"github.com/RPCU/ente-code/internal/codes"
	"github.com/RPCU/ente-code/internal/config"
	"github.com/RPCU/ente-code/internal/server"
)

// Version and Commit are set at build time with -ldflags -X.
var (
	Version = "dev"
	Commit  = "unknown"
)

// Execute runs the command named by args and returns the process exit code.
func Execute(args []string) int {
	command := "serve"
	if len(args) > 0 {
		command = args[0]
	}
	switch command {
	case "serve":
		log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
		if err := serve(log); err != nil {
			log.Error("stopped", "error", err)
			return 1
		}
		return 0
	case "version":
		fmt.Printf("ente-code %s (%s)\n", Version, Commit)
		return 0
	default:
		fmt.Fprintln(os.Stderr, "Usage: ente-code [serve|version]\n\nSettings are ENTE_CODE_* environment variables, see the README.")
		return 2
	}
}

func serve(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	store, err := codes.Open(cfg.DatabaseURL)
	if err != nil {
		// The driver's error could quote the DSN: never log it.
		return errors.New("ENTE_CODE_DATABASE_URL is not a valid Postgres address")
	}
	defer store.Close()
	a, err := auth.New(cfg, nil)
	if err != nil {
		return err
	}
	srv, err := server.New(cfg, log, a, store)
	if err != nil {
		return err
	}
	h := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- h.ListenAndServe() }()
	log.Info("listening", "port", cfg.Port, "version", Version)
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return h.Shutdown(shutdown)
}
