package main

import (
	"io"
	"testing"
)

// BenchmarkRootCmd is the in-process cost of the control: build the empty
// command tree and run it with no arguments. Allocation counts are exact under
// load; the time is only indicative there.
func BenchmarkRootCmd(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c := RootCmd()
		c.SetArgs([]string{})
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		if err := c.Execute(); err != nil {
			b.Fatal(err)
		}
	}
}
