//go:build !unix

package main

import "os"

// Where there is no open(2) to call, the os package does it.

func openRead(path string) (*os.File, error) { return os.Open(path) }

// rawFile is an *os.File here.
type rawFile = os.File

func openFile(path string, flag int, perm os.FileMode) (*rawFile, error) {
	return os.OpenFile(path, flag, perm)
}
