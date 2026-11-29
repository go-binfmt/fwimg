//go:build fwimg_probe_build

package main

// probeMain, in this build, builds the command tree and ends the process
// without parsing or running anything: the cost of the construction.
func probeMain() bool {
	_ = RootCmd()
	return true
}
