//go:build !linux

package loader

import (
	"context"
	"errors"
	"io"

	"github.com/installit/ebpf/internal/cli"
)

// Run returns an unsupported error on non-Linux hosts so cross-platform tests build cleanly.
func Run(_ context.Context, _ cli.Config, _ io.Writer, _ io.Writer) error {
	return errors.New("installit-ebpf tracer requires Linux")
}
