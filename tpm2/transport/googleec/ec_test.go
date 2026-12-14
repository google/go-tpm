package googleec

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

type fakeDispatcher struct {
	gotCmd   []byte
	rsp      []byte
	err      error
	closed   bool
	closeErr error
}

func (f *fakeDispatcher) DispatchCommand(_ context.Context, cmd []byte) ([]byte, error) {
	f.gotCmd = append([]byte(nil), cmd...)
	if f.err != nil {
		return nil, f.err
	}
	return f.rsp, nil
}

func (f *fakeDispatcher) Close() error {
	f.closed = true
	return f.closeErr
}

func buildTestResponse(t *testing.T, structVersion uint8, resultCode uint16, dataLen uint16, payload []byte) []byte {
	t.Helper()
	hdr := ecHostResponseHeader{
		StructVersion: structVersion,
		ResultCode:    resultCode,
		DataLen:       dataLen,
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, hdr); err != nil {
		t.Fatalf("binary.Write(hdr) failed: %v", err)
	}
	buf.Write(payload)
	raw := buf.Bytes()
	raw[1] = getECChecksum(raw)
	return raw
}

func TestFormatCommand(t *testing.T) {
	type sampleArg struct {
		A uint16
		B uint8
	}

	tests := []struct {
		name        string
		cmd         Command
		args        []any
		wantPayload []byte
	}{
		{
			name:        "empty_args",
			cmd:         Command{Code: 0x1234, Version: 1},
			wantPayload: nil,
		},
		{
			name:        "raw_bytes",
			cmd:         Command{Code: ecTitanSendTPMCommand, Version: 0},
			args:        []any{[]byte{0x80, 0x01, 0x00, 0x00}},
			wantPayload: []byte{0x80, 0x01, 0x00, 0x00},
		},
		{
			name:        "struct_and_primitive",
			cmd:         Command{Code: 0x0042, Version: 2},
			args:        []any{sampleArg{A: 0x0201, B: 0x03}, uint16(0x0504)},
			wantPayload: []byte{0x01, 0x02, 0x03, 0x04, 0x05},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := formatCommand(tc.cmd, tc.args...)
			if err != nil {
				t.Fatalf("formatCommand(%+v, %v) returned unexpected error: %v", tc.cmd, tc.args, err)
			}
			if len(got) != HostHeaderLen+len(tc.wantPayload) {
				t.Fatalf("len(formatCommand) = %d, want %d", len(got), HostHeaderLen+len(tc.wantPayload))
			}
			if sum := getECChecksum(got); sum != 0 {
				t.Errorf("getECChecksum(got) = %d, want 0", sum)
			}
			var hdr ecHostRequestHeader
			if err := binary.Read(bytes.NewReader(got[:HostHeaderLen]), binary.LittleEndian, &hdr); err != nil {
				t.Fatalf("binary.Read(hdr) failed: %v", err)
			}
			if hdr.StructVersion != ecHostHeaderVersion {
				t.Errorf("hdr.StructVersion = %d, want %d", hdr.StructVersion, ecHostHeaderVersion)
			}
			if hdr.Command != tc.cmd.Code {
				t.Errorf("hdr.Command = %#x, want %#x", hdr.Command, tc.cmd.Code)
			}
			if hdr.CommandVersion != tc.cmd.Version {
				t.Errorf("hdr.CommandVersion = %d, want %d", hdr.CommandVersion, tc.cmd.Version)
			}
			if hdr.Reserved != 0 {
				t.Errorf("hdr.Reserved = %d, want 0", hdr.Reserved)
			}
			if int(hdr.DataLen) != len(tc.wantPayload) {
				t.Errorf("hdr.DataLen = %d, want %d", hdr.DataLen, len(tc.wantPayload))
			}
			if !bytes.Equal(got[HostHeaderLen:], tc.wantPayload) {
				t.Errorf("payload = %x, want %x", got[HostHeaderLen:], tc.wantPayload)
			}
		})
	}
}

func TestFormatCommandErrors(t *testing.T) {
	tests := []struct {
		name string
		args []any
	}{
		{
			name: "oversized_payload",
			args: []any{make([]byte, math.MaxUint16+1)},
		},
		{
			name: "unsupported_arg_type",
			args: []any{"not-fixed-size"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := formatCommand(Command{Code: 1}, tc.args...); err == nil {
				t.Errorf("formatCommand() succeeded, want error")
			}
		})
	}
}

func TestPeekResponse(t *testing.T) {
	t.Run("valid_empty_payload", func(t *testing.T) {
		rsp := buildTestResponse(t, ecHostHeaderVersion, 0, 0, nil)
		got, err := PeekResponse(rsp)
		if err != nil {
			t.Fatalf("PeekResponse() returned unexpected error: %v", err)
		}
		if got != 0 {
			t.Errorf("PeekResponse() = %d, want 0", got)
		}
	})

	t.Run("valid_header_only_for_nonzero_payload", func(t *testing.T) {
		rsp := buildTestResponse(t, ecHostHeaderVersion, 0, 12, make([]byte, 12))
		got, err := PeekResponse(rsp[:HostHeaderLen])
		if err != nil {
			t.Fatalf("PeekResponse() returned unexpected error: %v", err)
		}
		if got != 12 {
			t.Errorf("PeekResponse() = %d, want 12", got)
		}
	})

	errTests := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{
			name:  "empty",
			input: nil,
		},
		{
			name:  "too_short",
			input: make([]byte, HostHeaderLen-1),
		},
		{
			name:  "unsupported_version",
			input: buildTestResponse(t, 2, 0, 0, nil),
		},
		{
			name:    "ec_error",
			input:   buildTestResponse(t, ecHostHeaderVersion, uint16(ErrBusy), 0, nil),
			wantErr: ErrBusy,
		},
		{
			name:    "extended_error",
			input:   buildTestResponse(t, ecHostHeaderVersion, 0x0105, 0, nil),
			wantErr: ExtendedError(0x0105),
		},
	}

	for _, tc := range errTests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PeekResponse(tc.input)
			if err == nil {
				t.Fatalf("PeekResponse() succeeded, want error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("PeekResponse() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseResponse(t *testing.T) {
	t.Run("valid_payload", func(t *testing.T) {
		want := []byte{0xde, 0xad, 0xbe, 0xef}
		rsp := buildTestResponse(t, ecHostHeaderVersion, 0, uint16(len(want)), want)
		got, err := parseResponse(rsp)
		if err != nil {
			t.Fatalf("parseResponse() returned unexpected error: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("parseResponse() = %x, want %x", got, want)
		}
	})

	t.Run("valid_empty_payload", func(t *testing.T) {
		rsp := buildTestResponse(t, ecHostHeaderVersion, 0, 0, nil)
		got, err := parseResponse(rsp)
		if err != nil {
			t.Fatalf("parseResponse() returned unexpected error: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("parseResponse() = %x, want empty", got)
		}
	})

	badChecksum := buildTestResponse(t, ecHostHeaderVersion, 0, 2, []byte{0xaa, 0xbb})
	badChecksum[len(badChecksum)-1] ^= 0xff

	errTests := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{
			name:  "too_short",
			input: []byte{0x03, 0x01, 0x02},
		},
		{
			name:  "too_long",
			input: make([]byte, math.MaxUint16+HostHeaderLen+1),
		},
		{
			name:  "bad_checksum",
			input: badChecksum,
		},
		{
			name:  "data_len_mismatch_short",
			input: buildTestResponse(t, ecHostHeaderVersion, 0, 10, []byte{0x01, 0x02}),
		},
		{
			name:  "data_len_mismatch_long",
			input: buildTestResponse(t, ecHostHeaderVersion, 0, 1, []byte{0x01, 0x02}),
		},
		{
			name:    "ec_error",
			input:   buildTestResponse(t, ecHostHeaderVersion, uint16(ErrInvalidParam), 0, nil),
			wantErr: ErrInvalidParam,
		},
	}

	for _, tc := range errTests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseResponse(tc.input)
			if err == nil {
				t.Fatalf("parseResponse() succeeded, want error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("parseResponse() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestSendCommand(t *testing.T) {
	wantRsp := []byte{0x01, 0x02, 0x03}
	fd := &fakeDispatcher{
		rsp: buildTestResponse(t, ecHostHeaderVersion, 0, uint16(len(wantRsp)), wantRsp),
	}

	got, err := SendCommand(t.Context(), fd, Command{Code: 0x0010, Version: 1}, []byte{0x0a, 0x0b})
	if err != nil {
		t.Fatalf("SendCommand() returned unexpected error: %v", err)
	}
	if !bytes.Equal(got, wantRsp) {
		t.Errorf("SendCommand() = %x, want %x", got, wantRsp)
	}

	dispatchErr := errors.New("transport failed")
	fdErr := &fakeDispatcher{err: dispatchErr}
	if _, err := SendCommand(t.Context(), fdErr, Command{Code: 0x0010}); !errors.Is(err, dispatchErr) {
		t.Errorf("SendCommand() error = %v, want %v", err, dispatchErr)
	}
}

func TestNewTPM(t *testing.T) {
	tpmReq := []byte{0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00}
	tpmRsp := []byte{0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00}
	fd := &fakeDispatcher{
		rsp: buildTestResponse(t, ecHostHeaderVersion, 0, uint16(len(tpmRsp)), tpmRsp),
	}

	tpm := NewTPM(fd)
	gotRsp, err := tpm.Send(tpmReq)
	if err != nil {
		t.Fatalf("tpm.Send() returned unexpected error: %v", err)
	}
	if !bytes.Equal(gotRsp, tpmRsp) {
		t.Errorf("tpm.Send() = %x, want %x", gotRsp, tpmRsp)
	}

	var hdr ecHostRequestHeader
	if err := binary.Read(bytes.NewReader(fd.gotCmd[:HostHeaderLen]), binary.LittleEndian, &hdr); err != nil {
		t.Fatalf("binary.Read(hdr) failed: %v", err)
	}
	if hdr.Command != ecTitanSendTPMCommand {
		t.Errorf("EC command code = %#x, want %#x", hdr.Command, ecTitanSendTPMCommand)
	}
	if hdr.CommandVersion != 0 {
		t.Errorf("EC command version = %d, want 0", hdr.CommandVersion)
	}
	if !bytes.Equal(fd.gotCmd[HostHeaderLen:], tpmReq) {
		t.Errorf("EC request payload = %x, want %x", fd.gotCmd[HostHeaderLen:], tpmReq)
	}

	if err := tpm.Close(); err != nil {
		t.Errorf("tpm.Close() returned unexpected error: %v", err)
	}
	if !fd.closed {
		t.Errorf("tpm.Close() did not close underlying CommandDispatcher")
	}
}
