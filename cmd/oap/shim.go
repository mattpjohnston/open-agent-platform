package main

import (
	"errors"

	"github.com/spf13/cobra"
)

func newShimCmd(_ *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "shim",
		Short: "Bridge container loopback HTTP/SSE requests to the host UDS proxy",
		RunE: func(_ *cobra.Command, _ []string) error {
			return errors.New("shim command not yet wired")
		},
	}
}
