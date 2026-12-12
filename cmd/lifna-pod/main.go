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
	"github.com/lifnaio/lifna-pod/internal/protocol"
	"github.com/lifnaio/lifna-pod/internal/state"
)

const usage = `lifna-pod: the Lifna Pod agent

Usage:
  lifna-pod enrol <core-url> <token>   Enrol this server with Lifna Core (token from Core, single use)
  lifna-pod run                        Send heartbeats to Core until stopped (run by systemd)
  lifna-pod status                     Show enrolment and connection state
  lifna-pod disconnect                 Stop talking to Core; sites keep serving
  lifna-pod reconnect                  Undo disconnect
  lifna-pod version                    Print agent and protocol versions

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
	case "version":
		fmt.Printf("lifna-pod %s (protocol %s)\n", agent.Version, protocol.Version)
		return nil
	default:
		flag.Usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}
