// Package googleipmi provides functions for connecting to and initializing a
// Titan TPM IPMI device.
package googleipmi

import (
	"fmt"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/googleec"
)

// Open creates a TPM connection to a Titan device via IPMI.
func Open() (transport.TPMCloser, error) {
	opts := options{
		DevicePath: "/dev/ipmi0",
	}

	titan, err := new(opts)
	if err != nil {
		return nil, fmt.Errorf("[IPMI TPM] err: %w", err)
	}
	return googleec.NewTPM(titan), nil
}
