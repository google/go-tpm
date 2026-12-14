//go:build linux

package googlemtd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2/transport/googleec"
	"golang.org/x/sys/unix"
)

func createTempMailboxFile(t *testing.T, size int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mtd0")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("os.OpenFile(%q) failed: %v", path, err)
	}
	if size > 0 {
		if err := f.Truncate(size); err != nil {
			f.Close()
			t.Fatalf("Truncate(%d) failed: %v", size, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	return path
}

func makeECResponse(resultCode uint16, dataLen uint16, payload []byte) []byte {
	hdr := make([]byte, googleec.HostHeaderLen)
	hdr[0] = 3 // StructVersion
	binary.LittleEndian.PutUint16(hdr[2:4], resultCode)
	binary.LittleEndian.PutUint16(hdr[4:6], dataLen)
	raw := append(hdr, payload...)
	var sum byte
	for _, b := range raw {
		sum += b
	}
	raw[1] = -sum
	return raw
}

func TestOpenErrors(t *testing.T) {
	validFile := createTempMailboxFile(t, DefaultMailboxSize)

	tests := []struct {
		name    string
		opts    Options
		wantErr error
	}{
		{
			name:    "non_existent_path",
			opts:    Options{Path: filepath.Join(t.TempDir(), "missing")},
			wantErr: os.ErrNotExist,
		},
		{
			name: "empty_path",
			opts: Options{},
		},
		{
			name: "negative_mailbox_address",
			opts: Options{Path: validFile, MailboxAddress: -1},
		},
		{
			name: "mailbox_size_too_small",
			opts: Options{Path: validFile, MailboxSize: minMailboxSize - 1},
		},
		{
			name: "mailbox_size_too_large",
			opts: Options{Path: validFile, MailboxSize: maxMailboxSize + 1},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tpm, err := Open(tc.opts)
			if tpm != nil {
				tpm.Close()
				t.Errorf("Open(%+v) returned non-nil TPM, want nil", tc.opts)
			}
			if err == nil {
				t.Fatalf("Open(%+v) succeeded, want error", tc.opts)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("Open(%+v) error = %v, want %v", tc.opts, err, tc.wantErr)
			}
		})
	}
}

func TestNewDispatcherOptions(t *testing.T) {
	path := createTempMailboxFile(t, DefaultMailboxSize)

	t.Run("offset_zero_and_default_size", func(t *testing.T) {
		d, err := newDispatcher(Options{Path: path})
		if err != nil {
			t.Fatalf("newDispatcher() returned unexpected error: %v", err)
		}
		defer d.Close()

		if d.mailboxAddress != 0 {
			t.Errorf("d.mailboxAddress = %#x, want 0", d.mailboxAddress)
		}
		if d.mailboxSize != DefaultMailboxSize {
			t.Errorf("d.mailboxSize = %d, want %d", d.mailboxSize, DefaultMailboxSize)
		}
	})

	t.Run("custom_offset_and_max_size", func(t *testing.T) {
		d, err := newDispatcher(Options{
			Path:           path,
			MailboxAddress: DefaultMailboxAddress,
			MailboxSize:    maxMailboxSize,
		})
		if err != nil {
			t.Fatalf("newDispatcher() returned unexpected error: %v", err)
		}
		defer d.Close()

		if d.mailboxAddress != DefaultMailboxAddress {
			t.Errorf("d.mailboxAddress = %#x, want %#x", d.mailboxAddress, DefaultMailboxAddress)
		}
		if d.mailboxSize != maxMailboxSize {
			t.Errorf("d.mailboxSize = %d, want %d", d.mailboxSize, maxMailboxSize)
		}
	})
}

func TestSend(t *testing.T) {
	tests := []struct {
		name           string
		mailboxAddress int64
		mailboxSize    int64
		cmd            []byte
		wantErr        bool
	}{
		{
			name:           "offset_zero",
			mailboxAddress: 0,
			mailboxSize:    DefaultMailboxSize,
			cmd:            []byte{0x03, 0x00, 0x33, 0x3e, 0x00, 0x00, 0x02, 0x00, 0xaa, 0xbb},
		},
		{
			name:           "nonzero_offset",
			mailboxAddress: 128,
			mailboxSize:    DefaultMailboxSize,
			cmd:            []byte{0xde, 0xad, 0xbe, 0xef},
		},
		{
			name:           "exact_mailbox_size",
			mailboxAddress: 0,
			mailboxSize:    DefaultMailboxSize,
			cmd:            bytes.Repeat([]byte{0x5a}, DefaultMailboxSize),
		},
		{
			name:           "exceeds_mailbox_size",
			mailboxAddress: 0,
			mailboxSize:    DefaultMailboxSize,
			cmd:            make([]byte, DefaultMailboxSize+1),
			wantErr:        true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := createTempMailboxFile(t, tc.mailboxAddress+tc.mailboxSize)
			d, err := newDispatcher(Options{
				Path:           path,
				MailboxAddress: tc.mailboxAddress,
				MailboxSize:    tc.mailboxSize,
			})
			if err != nil {
				t.Fatalf("newDispatcher() failed: %v", err)
			}
			defer d.Close()

			err = d.send(tc.cmd)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("send() succeeded, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("send() returned unexpected error: %v", err)
			}

			got := make([]byte, len(tc.cmd))
			if _, err := d.mtd.ReadAt(got, tc.mailboxAddress); err != nil {
				t.Fatalf("ReadAt() failed: %v", err)
			}
			if !bytes.Equal(got, tc.cmd) {
				t.Errorf("mailbox bytes at offset %d = %x, want %x", tc.mailboxAddress, got, tc.cmd)
			}
		})
	}
}

func TestReceive(t *testing.T) {
	maxPayload := bytes.Repeat([]byte{0x42}, DefaultMailboxSize-googleec.HostHeaderLen)

	tests := []struct {
		name           string
		mailboxAddress int64
		fileSize       int64
		contents       []byte
		want           []byte
		wantErr        bool
		wantErrIs      error
	}{
		{
			name:           "valid_payload_offset_zero",
			mailboxAddress: 0,
			fileSize:       DefaultMailboxSize,
			contents:       makeECResponse(0, 4, []byte{0x01, 0x02, 0x03, 0x04}),
			want:           makeECResponse(0, 4, []byte{0x01, 0x02, 0x03, 0x04}),
		},
		{
			name:           "valid_payload_nonzero_offset",
			mailboxAddress: 64,
			fileSize:       64 + DefaultMailboxSize,
			contents:       makeECResponse(0, 3, []byte{0xaa, 0xbb, 0xcc}),
			want:           makeECResponse(0, 3, []byte{0xaa, 0xbb, 0xcc}),
		},
		{
			name:           "valid_empty_payload_exact_header_file",
			mailboxAddress: 0,
			fileSize:       googleec.HostHeaderLen,
			contents:       makeECResponse(0, 0, nil),
			want:           makeECResponse(0, 0, nil),
		},
		{
			name:           "valid_full_mailbox_payload",
			mailboxAddress: 0,
			fileSize:       DefaultMailboxSize,
			contents:       makeECResponse(0, uint16(len(maxPayload)), maxPayload),
			want:           makeECResponse(0, uint16(len(maxPayload)), maxPayload),
		},
		{
			name:           "short_header",
			mailboxAddress: 0,
			fileSize:       4,
			contents:       []byte{0x03, 0x00, 0x00, 0x00},
			wantErr:        true,
		},
		{
			name:           "ec_error_in_header",
			mailboxAddress: 0,
			fileSize:       DefaultMailboxSize,
			contents:       makeECResponse(uint16(googleec.ErrBusy), 0, nil),
			wantErr:        true,
			wantErrIs:      googleec.ErrBusy,
		},
		{
			name:           "response_exceeds_mailbox_size",
			mailboxAddress: 0,
			fileSize:       DefaultMailboxSize,
			contents:       makeECResponse(0, DefaultMailboxSize, nil),
			wantErr:        true,
		},
		{
			name:           "truncated_payload",
			mailboxAddress: 0,
			fileSize:       googleec.HostHeaderLen + 2,
			contents:       makeECResponse(0, 10, []byte{0x01, 0x02}),
			wantErr:        true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := createTempMailboxFile(t, tc.fileSize)
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatalf("os.OpenFile() failed: %v", err)
			}
			if _, err := f.WriteAt(tc.contents, tc.mailboxAddress); err != nil {
				f.Close()
				t.Fatalf("WriteAt() failed: %v", err)
			}
			if err := f.Close(); err != nil {
				t.Fatalf("Close() failed: %v", err)
			}

			d, err := newDispatcher(Options{
				Path:           path,
				MailboxAddress: tc.mailboxAddress,
				MailboxSize:    DefaultMailboxSize,
			})
			if err != nil {
				t.Fatalf("newDispatcher() failed: %v", err)
			}
			defer d.Close()

			got, err := d.receive()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("receive() succeeded with %x, want error", got)
				}
				if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
					t.Errorf("receive() error = %v, want %v", err, tc.wantErrIs)
				}
				return
			}
			if err != nil {
				t.Fatalf("receive() returned unexpected error: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("receive() = %x, want %x", got, tc.want)
			}
		})
	}
}

func TestFlockMutualExclusionAndUnlockOnError(t *testing.T) {
	path := createTempMailboxFile(t, DefaultMailboxSize)
	d, err := newDispatcher(Options{Path: path})
	if err != nil {
		t.Fatalf("newDispatcher() failed: %v", err)
	}
	defer d.Close()

	other, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("os.OpenFile() failed: %v", err)
	}
	defer other.Close()

	tryNonBlockingLock := func() error {
		t.Helper()
		rawConn, err := other.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn() failed: %v", err)
		}
		var lockErr error
		if err := rawConn.Control(func(fd uintptr) {
			lockErr = unix.Flock(int(fd), unix.LOCK_EX|unix.LOCK_NB)
		}); err != nil {
			t.Fatalf("Control() failed: %v", err)
		}
		return lockErr
	}

	if err := d.lock(); err != nil {
		t.Fatalf("d.lock() failed: %v", err)
	}
	if err := tryNonBlockingLock(); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Errorf("concurrent non-blocking flock error = %v, want EWOULDBLOCK", err)
	}
	if err := d.unlock(); err != nil {
		t.Fatalf("d.unlock() failed: %v", err)
	}
	if err := tryNonBlockingLock(); err != nil {
		t.Fatalf("non-blocking flock after unlock failed: %v", err)
	}
	// Release lock held by other before exercising DispatchCommand.
	rawConn, err := other.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn() failed: %v", err)
	}
	if err := rawConn.Control(func(fd uintptr) {
		_ = unix.Flock(int(fd), unix.LOCK_UN)
	}); err != nil {
		t.Fatalf("Control() failed: %v", err)
	}

	// Verify DispatchCommand releases flock even when send fails.
	if _, err := d.DispatchCommand(t.Context(), make([]byte, DefaultMailboxSize+1)); err == nil {
		t.Fatalf("DispatchCommand(oversized) succeeded, want error")
	}
	if err := tryNonBlockingLock(); err != nil {
		t.Errorf("non-blocking flock after failed DispatchCommand failed: %v", err)
	}
}

func TestDispatchCommandConcurrent(t *testing.T) {
	path := createTempMailboxFile(t, DefaultMailboxSize)
	d, err := newDispatcher(Options{Path: path})
	if err != nil {
		t.Fatalf("newDispatcher() failed: %v", err)
	}
	defer d.Close()

	// Write a valid 8-byte response-shaped command so both send and receive succeed
	// against the passive backing file while exercising d.mu and flock under -race.
	validBytes := makeECResponse(0, 0, nil)

	ctx := t.Context()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rsp, err := d.DispatchCommand(ctx, validBytes)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(rsp, validBytes) {
				errs <- errors.New("unexpected response bytes")
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent DispatchCommand failed: %v", err)
	}
}
