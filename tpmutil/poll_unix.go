//go:build linux || darwin

package tpmutil

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// poll blocks until the file descriptor is ready for reading or an error occurs.
func poll(f *os.File) error {
	var (
		fds = []unix.PollFd{{
			Fd:     int32(f.Fd()),
			Events: 0x1, // POLLIN
		}}
		timeout = -1 // Indefinite timeout
	)

	// Retry on EINTR: poll(2)/ppoll(2) are never automatically restarted even
	// with SA_RESTART (see signal(7)).
	for {
		_, err := unix.Poll(fds, timeout)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		break
	}

	// Revents is filled in by the kernel.
	// If the expected event happened, Revents should match Events.
	if fds[0].Revents != fds[0].Events {
		return fmt.Errorf("unexpected poll Revents 0x%x", fds[0].Revents)
	}
	return nil
}
