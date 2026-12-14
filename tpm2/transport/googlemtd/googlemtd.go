//go:build linux

// Package googlemtd provides functions for connecting to a Titan TPM over a
// Linux MTD or nvmem mailbox device.
package googlemtd

import (
	"fmt"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/googleec"
)

// Open creates a TPM connection to a Titan device via an MTD or nvmem mailbox.
func Open(opts Options) (transport.TPMCloser, error) {
	d, err := newDispatcher(opts)
	if err != nil {
		return nil, fmt.Errorf("opening MTD TPM: %w", err)
	}
	return googleec.NewTPM(d), nil
}
