package googleec

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeError(t *testing.T) {
	if err := DecodeError(0); err != nil {
		t.Errorf("DecodeError(0) = %v, want nil", err)
	}

	ecErrors := []struct {
		code uint16
		want Error
		str  string
	}{
		{1, ErrInvalidCommand, "EC_RES_INVALID_COMMAND"},
		{2, ErrGenericError, "EC_RES_ERROR"},
		{3, ErrInvalidParam, "EC_RES_INVALID_PARAM"},
		{4, ErrAccessDenied, "EC_RES_ACCESS_DENIED"},
		{5, ErrInvalidResponse, "EC_RES_INVALID_RESPONSE"},
		{6, ErrInvalidVersion, "EC_RES_INVALID_VERSION"},
		{7, ErrInvalidChecksum, "EC_RES_INVALID_CHECKSUM"},
		{8, ErrInProgress, "EC_RES_IN_PROGRESS"},
		{9, ErrUnavailable, "EC_RES_UNAVAILABLE"},
		{10, ErrTimeout, "EC_RES_TIMEOUT"},
		{11, ErrOverflow, "EC_RES_OVERFLOW"},
		{12, ErrInvalidHeader, "EC_RES_INVALID_HEADER"},
		{13, ErrRequestTruncated, "EC_RES_REQUEST_TRUNCATED"},
		{14, ErrResponseTooBig, "EC_RES_RESPONSE_TOO_BIG"},
		{15, ErrBusError, "EC_RES_BUS_ERROR"},
		{16, ErrBusy, "EC_RES_BUSY"},
		{17, ErrInvalidHeaderVersion, "EC_RES_INVALID_HEADER_VERSION"},
		{18, ErrInvalidHeaderCRC, "EC_RES_INVALID_HEADER_CRC"},
		{19, ErrInvalidDataCRC, "EC_RES_INVALID_DATA_CRC"},
		{20, ErrDupUnavailable, "EC_RES_DUP_UNAVAILABLE"},
	}

	for _, tc := range ecErrors {
		err := DecodeError(tc.code)
		if !errors.Is(err, tc.want) {
			t.Errorf("DecodeError(%d) = %T(%v), want %v", tc.code, err, err, tc.want)
		}
		if got := err.Error(); got != tc.str {
			t.Errorf("Error(%d).Error() = %q, want %q", tc.code, got, tc.str)
		}
	}

	if got := Error(0x42).Error(); !strings.Contains(got, "42") {
		t.Errorf("Error(0x42).Error() = %q, want hex code 42", got)
	}

	for _, code := range []uint16{21, 0x0100, 0xffff} {
		err := DecodeError(code)
		var ext ExtendedError
		if !errors.As(err, &ext) {
			t.Errorf("DecodeError(%#x) = %T(%v), want ExtendedError", code, err, err)
			continue
		}
		if uint16(ext) != code {
			t.Errorf("ExtendedError = %#x, want %#x", uint16(ext), code)
		}
		if ext.Error() == "" {
			t.Errorf("ExtendedError(%#x).Error() returned empty string", code)
		}
	}
}
