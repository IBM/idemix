/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package bbs

import (
	"crypto/rand"
	"testing"

	ml "github.com/IBM/mathlib"
	"github.com/stretchr/testify/require"
)

// TestZeroKeyRejected checks that the zero secret key and its identity public key are
// rejected. Under the identity public key anyone can forge a signature as A = B^(1/e).
func TestZeroKeyRejected(t *testing.T) {
	for i, curve := range ml.Curves {
		t.Run("with curve "+ml.CurveIDToString(ml.CurveID(i)), func(t *testing.T) {
			bl := NewBBSLib(curve)
			scheme := New(curve)
			messages := [][]byte{[]byte("message1"), []byte("message2")}

			zero := make([]byte, curve.ScalarByteSize)

			_, err := bl.UnmarshalPrivateKey(zero)
			require.EqualError(t, err, "invalid private key: zero")

			_, err = scheme.Sign(messages, zero)
			require.ErrorContains(t, err, "invalid private key: zero")

			identity := curve.NewG2().Compressed()

			_, err = bl.UnmarshalPublicKey(identity)
			require.Error(t, err)

			// Forge a signature without a secret key.
			pk := &PublicKey{PointG2: curve.NewG2(), curve: curve}
			pkWithGenerators, err := pk.ToPublicKeyWithGenerators(len(messages))
			require.NoError(t, err)

			e := curve.NewRandomZr(rand.Reader)
			for e.IsZero() {
				e = curve.NewRandomZr(rand.Reader)
			}
			s := curve.NewRandomZr(rand.Reader)
			eInv := e.Copy()
			eInv.InvModP(curve.GroupOrder)

			msgsFr := MessagesToFr(messages, curve)
			b := ComputeB(s, msgsFr, pkWithGenerators, curve)
			forged := &Signature{A: b.Mul(eInv), E: e, S: s, curve: curve}

			// Direct verification rejects the identity public key as defense-in-depth...
			require.ErrorContains(t, forged.Verify(msgsFr, pkWithGenerators), "invalid public key: identity")
			require.ErrorContains(t, forged.VerifyWithB(msgsFr, &PublicKeyWithGenerators{w: curve.GenG2}, nil), "B is the identity")
			require.ErrorContains(t, forged.VerifyWithB(msgsFr, &PublicKeyWithGenerators{w: curve.GenG2}, curve.NewG1()), "B is the identity")

			// ...and ParseSignature / Verify reject identity signature A as well.
			identityA := &Signature{A: curve.NewG1(), E: e, S: s, curve: curve}
			identityABytes, err := identityA.ToBytes()
			require.NoError(t, err)
			_, err = bl.ParseSignature(identityABytes)
			require.ErrorContains(t, err, "A is the identity")

			// SignWithKeyFr and SignWithKeyB reject nil/zero private keys and nil/identity B even if UnmarshalPrivateKey is bypassed.
			_, err = scheme.SignWithKeyFr(msgsFr, len(messages), nil)
			require.ErrorContains(t, err, "invalid private key: zero")
			_, err = scheme.SignWithKeyFr(msgsFr, len(messages), &PrivateKey{FR: curve.NewZrFromInt(0), curve: curve})
			require.ErrorContains(t, err, "invalid private key: zero")
			_, err = scheme.SignWithKeyB(b, len(messages), &PrivateKey{FR: curve.NewZrFromInt(0), curve: curve})
			require.ErrorContains(t, err, "invalid private key: zero")

			validPriv := &PrivateKey{FR: curve.NewZrFromInt(1), curve: curve}
			_, err = scheme.SignWithKeyB(nil, len(messages), validPriv)
			require.ErrorContains(t, err, "B is the identity")
			_, err = scheme.SignWithKeyB(curve.NewG1(), len(messages), validPriv)
			require.ErrorContains(t, err, "B is the identity")

			// ...and top-level verification rejects the identity key at parse time.
			forgedBytes, err := forged.ToBytes()
			require.NoError(t, err)
			require.Error(t, scheme.Verify(messages, forgedBytes, identity))
		})
	}
}
