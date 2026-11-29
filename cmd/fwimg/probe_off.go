//go:build !fwimg_probe_exit && !fwimg_probe_build

package main

// probeMain is the hook the start-up study builds variants with
// (go-binfmt/fwimg#33): in the normal build it does nothing and is inlined
// away.
func probeMain() bool { return false }
