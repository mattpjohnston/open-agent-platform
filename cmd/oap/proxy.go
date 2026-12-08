package main

import (
	"errors"

	"github.com/spf13/cobra"
)

func newProxyCmd(_ *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "proxy",
		Short: "Run the host Unix domain socket inference proxy",
		RunE: func(_ *cobra.Command, _ []string) error {
			return errors.New("proxy command not yet wired")
		},
	}
}
