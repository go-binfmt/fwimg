//go:build fwimg_probe_lazy

package main

import "github.com/spf13/cobra"

// addSubcommands, in the lazy study build, builds nothing: the root of a
// conversion does not need the commands info and verify, and this build shows
// what building them costs (go-binfmt/fwimg#33). It is not a working CLI.
func addSubcommands(*cobra.Command) {}
