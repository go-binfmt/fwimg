package main

import (
	"io"
	"testing"
)

// BenchmarkStartupVersion is the in-process part of a process start: build
// the command tree, let cobra initialise itself and run --version. Allocations
// are exact under load; the time is only indicative there.
func BenchmarkStartupVersion(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c := RootCmd()
		c.SetArgs([]string{"--version"})
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		if err := c.Execute(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkStartupBuild is RootCmd alone.
func BenchmarkStartupBuild(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = RootCmd()
	}
}

// BenchmarkStartupHelp is the same as BenchmarkStartupVersion for --help.
func BenchmarkStartupHelp(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c := RootCmd()
		c.SetArgs([]string{"--help"})
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		if err := c.Execute(); err != nil {
			b.Fatal(err)
		}
	}
}
