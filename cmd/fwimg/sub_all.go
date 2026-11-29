//go:build !fwimg_probe_lazy

package main

import "github.com/spf13/cobra"

// addSubcommands attaches the subcommands to the root.
func addSubcommands(root *cobra.Command) { root.AddCommand(infoCmd(), verifyCmd()) }
