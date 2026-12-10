package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/installit/ebpf/internal/cli"
	"github.com/installit/ebpf/internal/loader"
	"github.com/installit/ebpf/internal/probe"
)

func main() {
	cfg, err := cli.ParseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "installit-ebpf: %v\n", err)
		os.Exit(2)
	}

	if cfg.Probe {
		res := probe.Run()
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(os.Stderr, "installit-ebpf: encode probe result: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := loader.Run(ctx, cfg, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "installit-ebpf: %v\n", err)
		os.Exit(1)
	}
}
