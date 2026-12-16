// Command lifna-pod is the Lifna Pod agent: it enrols a server with Lifna Core and keeps it reporting.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lifnaio/lifna-pod/internal/agent"
	"github.com/lifnaio/lifna-pod/internal/hostcfg"
	"github.com/lifnaio/lifna-pod/internal/protocol"
	"github.com/lifnaio/lifna-pod/internal/state"
	"github.com/lifnaio/lifna-pod/internal/upgrade"
)

const usage = `lifna-pod: the Lifna Pod agent

Usage:
  lifna-pod enrol <core-url> <token>   Enrol this server with Lifna Core (token from Core, single use)
  lifna-pod run                        Send heartbeats to Core until stopped (run by systemd)
  lifna-pod status                     Show enrolment and connection state
  lifna-pod disconnect                 Stop talking to Core; sites keep serving
  lifna-pod reconnect                  Undo disconnect
  lifna-pod version                    Print agent and protocol versions

Run as root by the installer and systemd:
  lifna-pod install-host-config        Install the agent's systemd units, updater and nightly restart
  lifna-pod self-update                Install an upgrade the agent staged, rolling back if it fails
  lifna-pod reboot-if-required         Restart the server if a security update needs it

Environment:
  LIFNA_POD_DIR   State directory (default /etc/lifna-pod)
`

func main() {
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)
	store := state.Store{Dir: state.DefaultDir()}

	if err := run(flag.Args(), store); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, store state.Store) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a := agent.New(store)

	switch args[0] {
	case "enrol", "enroll":
		if len(args) != 3 {
			return errors.New("usage: lifna-pod enrol <core-url> <token>")
		}
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		st, err := a.Enrol(ctx, args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Printf("Enrolled as %s (server %d) with %s.\n", st.ServerSlug, st.ServerID, st.CoreURL)
		return nil
	case "run":
		return a.Run(ctx)
	case "status":
		st, err := store.Load()
		if err != nil {
			return err
		}
		fmt.Printf("Core:          %s\nServer:        %s (id %d)\nProtocol:      %s\nDisconnected:  %v\n", st.CoreURL, st.ServerSlug, st.ServerID, st.ProtocolVersion, store.Disconnected())
		return nil
	case "disconnect":
		if err := store.SetDisconnected(true); err != nil {
			return err
		}
		fmt.Println("Disconnected from Core. Sites keep serving. Run `lifna-pod reconnect` to resume.")
		return nil
	case "reconnect":
		return store.SetDisconnected(false)
	case "install-host-config":
		if err := requireRoot(); err != nil {
			return err
		}
		return hostcfg.Default(store.Dir).Install(ctx)
	case "self-update":
		if err := requireRoot(); err != nil {
			return err
		}
		// The outcome goes to Core in the next heartbeat. Exiting 0 even after a rollback keeps the path
		// unit from treating its service as failed and refusing the next upgrade.
		res := upgrade.DefaultApplier(store.Dir).Apply(ctx)
		if res.Status == "failed" || res.Status == "rolled_back" {
			fmt.Fprintf(os.Stderr, "upgrade to %s %s: %s\n", res.Version, res.Status, res.Error)
		}
		return nil
	case "reboot-if-required":
		if err := requireRoot(); err != nil {
			return err
		}
		_, err := hostcfg.Default(store.Dir).RebootIfRequired(ctx, hostcfg.DefaultRebootPolicy)
		return err
	case "version":
		fmt.Printf("lifna-pod %s (protocol %s)\n", agent.Version, protocol.Version)
		return nil
	default:
		flag.Usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("run this as root")
	}
	return nil
}
