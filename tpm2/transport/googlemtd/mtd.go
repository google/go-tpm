//go:build linux

package googlemtd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/google/go-tpm/tpm2/transport/googleec"
	"golang.org/x/sys/unix"
)

const (
	// DefaultMailboxAddress is the default flash address of the Titan EC mailbox
	// on 64 MiB whole-flash MTD layouts.
	DefaultMailboxAddress = 0x3ff0000
	// DefaultMailboxSize is the default size of the Titan EC mailbox in bytes.
	DefaultMailboxSize = 1024

	minMailboxSize = 1024
	maxMailboxSize = 4096
)

// Options contains the configuration settings for connecting to a Titan over MTD.
type Options struct {
	// Path is the path to the MTD or nvmem device, e.g., /dev/mtd0 or
	// /sys/bus/nvmem/devices/hoth-mailbox0/nvmem.
	Path string
	// MailboxAddress is the byte offset of the mailbox within the device.
	// A value of 0 accesses the start of the device (e.g., for a dedicated
	// mailbox partition or nvmem device). For whole-flash MTD devices, callers
	// may pass DefaultMailboxAddress or a platform-specific offset.
	MailboxAddress int64
	// MailboxSize is the size of the mailbox in bytes.
	// If 0, DefaultMailboxSize (1024) is used.
	MailboxSize int64
}

// dispatcher implements googleec.CommandDispatcher over an MTD or nvmem device.
type dispatcher struct {
	mu             sync.Mutex
	mtd            *os.File
	mailboxAddress int64
	mailboxSize    int64
}

// newDispatcher initializes a new connection to the Titan over MTD.
func newDispatcher(opts Options) (*dispatcher, error) {
	if opts.Path == "" {
		return nil, fmt.Errorf("mtd device path must be non-empty")
	}
	if opts.MailboxAddress < 0 {
		return nil, fmt.Errorf("mailbox address %d must be non-negative", opts.MailboxAddress)
	}

	mailboxSize := opts.MailboxSize
	if mailboxSize == 0 {
		mailboxSize = DefaultMailboxSize
	}
	if mailboxSize < minMailboxSize {
		return nil, fmt.Errorf("mailbox size %d is too small (minimum %d bytes)", mailboxSize, minMailboxSize)
	}
	if mailboxSize > maxMailboxSize {
		return nil, fmt.Errorf("mailbox size %d is too large (maximum %d bytes)", mailboxSize, maxMailboxSize)
	}

	mtd, err := os.OpenFile(opts.Path, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("could not open mtd device: %w", err)
	}

	return &dispatcher{
		mtd:            mtd,
		mailboxAddress: opts.MailboxAddress,
		mailboxSize:    mailboxSize,
	}, nil
}

// DispatchCommand implements googleec.CommandDispatcher.
func (d *dispatcher) DispatchCommand(_ context.Context, cmd []byte) (rsp []byte, retErr error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.lock(); err != nil {
		return nil, err
	}
	defer func() {
		if err := d.unlock(); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()

	if err := d.send(cmd); err != nil {
		return nil, err
	}
	return d.receive()
}

// Close closes the MTD connection to the Titan.
func (d *dispatcher) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.mtd.Close()
}

func (d *dispatcher) flock(how int) error {
	rawConn, err := d.mtd.SyscallConn()
	if err != nil {
		return err
	}
	var flockErr error
	if err := rawConn.Control(func(fd uintptr) {
		for {
			flockErr = unix.Flock(int(fd), how)
			if flockErr != unix.EINTR {
				return
			}
		}
	}); err != nil {
		return err
	}
	return flockErr
}

// lock acquires an exclusive advisory file lock on the MTD file.
func (d *dispatcher) lock() error {
	if err := d.flock(unix.LOCK_EX); err != nil {
		return fmt.Errorf("could not lock mtd file: %w", err)
	}
	return nil
}

// unlock releases the advisory file lock on the MTD file.
func (d *dispatcher) unlock() error {
	if err := d.flock(unix.LOCK_UN); err != nil {
		return fmt.Errorf("could not unlock mtd file: %w", err)
	}
	return nil
}

// send writes a request to the MTD device's mailbox.
func (d *dispatcher) send(cmd []byte) error {
	if int64(len(cmd)) > d.mailboxSize {
		return fmt.Errorf("command of size %d does not fit into the mailbox of size %d", len(cmd), d.mailboxSize)
	}

	n, err := d.mtd.WriteAt(cmd, d.mailboxAddress)
	if err != nil {
		return fmt.Errorf("could not write to mailbox: %w", err)
	}
	if n != len(cmd) {
		return fmt.Errorf("only sent %d out of %d bytes", n, len(cmd))
	}

	return nil
}

// receive reads the response from the MTD device's mailbox.
func (d *dispatcher) receive() ([]byte, error) {
	rsp := make([]byte, d.mailboxSize)
	read, err := d.mtd.ReadAt(rsp[:googleec.HostHeaderLen], d.mailboxAddress)
	if err != nil {
		return nil, fmt.Errorf("could not read EC response header from mailbox: %w", err)
	}
	if read != googleec.HostHeaderLen {
		return nil, fmt.Errorf("did not read enough data for an EC response header (only %d bytes)", read)
	}

	rest, err := googleec.PeekResponse(rsp[:googleec.HostHeaderLen])
	if err != nil {
		return nil, fmt.Errorf("could not parse EC response header from mailbox: %w", err)
	}

	if int64(rest) > d.mailboxSize-int64(googleec.HostHeaderLen) {
		return nil, fmt.Errorf("reported response size of %d bytes was too large to fit into the mailbox (size %d bytes)", int(rest)+googleec.HostHeaderLen, d.mailboxSize)
	}

	if rest > 0 {
		read, err = d.mtd.ReadAt(rsp[googleec.HostHeaderLen:googleec.HostHeaderLen+rest], d.mailboxAddress+int64(googleec.HostHeaderLen))
		if err != nil {
			return nil, fmt.Errorf("could not read EC response from mailbox: %w", err)
		}
		if read != int(rest) {
			return nil, fmt.Errorf("did not read all of the EC response after the header (only %d bytes)", read)
		}
	}

	return rsp[:googleec.HostHeaderLen+rest], nil
}
