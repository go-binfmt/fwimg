//go:build fwimg_probe_exit

package main

// probeMain, in this build, ends the process before the command tree is built:
// what is left is the cost of the binary (its size, its init) and of the Go
// runtime, with none of the construction.
func probeMain() bool { return true }
