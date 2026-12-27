package tpm2test

import (
	"crypto/sha256"
	"testing"

	. "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/testhelper"
)

// TestZeroValueTicket checks that a ticket left as its zero value is sent
// as a NULL ticket, which the TPM accepts in these commands.
func TestZeroValueTicket(t *testing.T) {
	thetpm := testhelper.Open(t)
	defer thetpm.Close()

	sk, cleanup := signingKey(t, thetpm)
	defer cleanup()

	t.Run("Sign", func(t *testing.T) {
		digest := sha256.Sum256([]byte("null ticket"))
		sign := Sign{
			KeyHandle: sk,
			Digest:    TPM2BDigest{Buffer: digest[:]},
			InScheme: TPMTSigScheme{
				Scheme: TPMAlgECDSA,
				Details: NewTPMUSigScheme(
					TPMAlgECDSA,
					&TPMSSchemeHash{HashAlg: TPMAlgSHA256},
				),
			},
			// Validation is not set: the key is not restricted, so
			// the TPM only needs a NULL hashcheck ticket.
		}
		if _, err := sign.Execute(thetpm); err != nil {
			t.Errorf("Sign() with a zero-valued Validation = %v", err)
		}
	})

	t.Run("PolicyAuthorize", func(t *testing.T) {
		sess, closeSess, err := PolicySession(thetpm, TPMAlgSHA256, 16, Trial())
		if err != nil {
			t.Fatalf("setting up trial session: %v", err)
		}
		defer func() {
			if err := closeSess(); err != nil {
				t.Errorf("closing trial session: %v", err)
			}
		}()

		// CheckTicket is not set: a trial session does not check the
		// ticket, so a NULL verified ticket is enough.
		policyAuthorize := PolicyAuthorize{
			PolicySession: sess.Handle(),
			KeySign:       sk.Name,
		}
		if _, err := policyAuthorize.Execute(thetpm); err != nil {
			t.Errorf("PolicyAuthorize() with a zero-valued CheckTicket = %v", err)
		}
	})
}
