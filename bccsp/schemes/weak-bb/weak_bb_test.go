/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package weakbb

import (
	"crypto/rand"
	"testing"

	math "github.com/IBM/mathlib"
	"github.com/stretchr/testify/require"
)

func TestWbbVerifyRejectsIdentityPublicKeyAndSignature(t *testing.T) {
	for i, curve := range math.Curves {
		t.Run(math.CurveIDToString(math.CurveID(i)), func(t *testing.T) {
			sk, pk := WbbKeyGen(curve, rand.Reader)
			require.False(t, sk.IsZero())

			m := curve.NewRandomZr(rand.Reader)
			for m.IsZero() {
				m = curve.NewRandomZr(rand.Reader)
			}

			// Valid signature verifies.
			sig := WbbSign(curve, sk, m)
			require.NoError(t, WbbVerify(curve, pk, sig, m))

			// Under the identity public key (sk = 0), g1^(1/m) satisfies the pairing check
			// e(g1^(1/m), O + g2^m) == e(g1, g2); WbbVerify must reject it.
			mInv := m.Copy()
			mInv.InvModP(curve.GroupOrder)
			forged := curve.GenG1.Mul(mInv)

			err := WbbVerify(curve, curve.NewG2(), forged, m)
			require.ErrorContains(t, err, "public key is the identity")

			err = WbbVerify(curve, pk, curve.NewG1(), m)
			require.ErrorContains(t, err, "signature is the identity")
		})
	}
}
