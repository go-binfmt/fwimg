//go:build !fwimg_probe_eager

package main

// probeEager is true in the control build of the start-up study
// (-tags fwimg_probe_eager), which builds every subcommand at every start.
const probeEager = false
