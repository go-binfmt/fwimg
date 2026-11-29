//go:build unix

package main

import (
	"io"
	"os"
	"syscall"
)

// os.Open and os.OpenFile put every descriptor they make through the runtime
// poller: SetNonblock (two fcntl calls), epoll_ctl, which a regular file refuses
// with EPERM, and the two fcntl calls that undo the first. The first of them
// also creates the epoll instance and its eventfd. A fwimg run opens two or
// three regular files and lives 1 ms, so those calls are a measurable part of
// it (go-binfmt/fwimg#33; os/file_unix.go newFile, Go 1.27.4). A regular file
// is never polled, so these helpers open it with the open(2) of package syscall
// and skip the registration.

// sysOpen is replaceable in tests: open(2) is not interrupted on demand.
var sysOpen = syscall.Open

// openFd is open(2) with O_CLOEXEC, which os.OpenFile always adds, retried on
// EINTR as os does.
func openFd(path string, flag int, perm uint32) (int, error) {
	// Bounded: a signal storm is an error, not a loop.
	var fd int
	var err error
	for range 100 {
		if fd, err = sysOpen(path, flag|syscall.O_CLOEXEC, perm); err != syscall.EINTR {
			break
		}
	}
	return fd, err
}

// openRead opens path read-only as an *os.File that is not registered with the
// poller (os.NewFile finds the descriptor blocking and leaves it alone). Like
// os.Open, a failure is a *os.PathError and a nil file.
func openRead(path string) (*os.File, error) {
	fd, err := openFd(path, syscall.O_RDONLY, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// rawFile is a descriptor read and written with read(2) and write(2) only: no
// *os.File, no finalizer, no poller.
type rawFile struct {
	fd   int
	name string
}

// openFile is os.OpenFile for a regular file, with the errors os gives.
func openFile(path string, flag int, perm os.FileMode) (*rawFile, error) {
	fd, err := openFd(path, flag, uint32(perm.Perm()))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return &rawFile{fd: fd, name: path}, nil
}

func (f *rawFile) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		n, err := syscall.Read(f.fd, p)
		switch {
		case err == syscall.EINTR:
			continue
		case err != nil:
			return 0, &os.PathError{Op: "read", Path: f.name, Err: err}
		case n == 0:
			return 0, io.EOF
		}
		return n, nil
	}
}

func (f *rawFile) Write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		n, err := syscall.Write(f.fd, p[done:])
		switch {
		case err == syscall.EINTR:
			continue
		case err != nil:
			return done, &os.PathError{Op: "write", Path: f.name, Err: err}
		case n == 0:
			return done, io.ErrShortWrite
		}
		done += n
	}
	return done, nil
}

func (f *rawFile) Close() error {
	if err := syscall.Close(f.fd); err != nil && err != syscall.EINTR {
		return &os.PathError{Op: "close", Path: f.name, Err: err}
	}
	return nil
}
