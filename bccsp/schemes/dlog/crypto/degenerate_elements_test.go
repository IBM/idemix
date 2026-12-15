/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package idemix

import (
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/IBM/idemix/bccsp/schemes/dlog/crypto/translator/amcl"
	bccsp "github.com/IBM/idemix/bccsp/types"
	math "github.com/IBM/mathlib"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDegenerateElementsRejected(t *testing.T) {
	curve := math.Curves[math.BN254]
	tr := &amcl.Gurvy{C: curve}
	idemix := &Idemix{Curve: curve, Translator: tr}

	attrs := []string{"OU", "Role", "EnrollmentID", "RevocationHandle"}
	ik, err := idemix.NewIssuerKey(attrs, rand.Reader, tr)
	require.NoError(t, err)

	t.Run("nymsignature_rejects_nil_and_identity_nym", func(t *testing.T) {
		zero := curve.NewZrFromInt(0)
		one := curve.NewZrFromInt(1)
		identityNym := curve.NewG1()

		// Signing rejects zero sk, zero RNym, and identity Nym.
		_, err := idemix.NewNymSignature(zero, curve.GenG1, one, ik.Ipk, []byte("msg"), rand.Reader, tr)
		require.ErrorContains(t, err, "user secret key is zero")
		_, err = idemix.NewNymSignature(one, curve.GenG1, zero, ik.Ipk, []byte("msg"), rand.Reader, tr)
		require.ErrorContains(t, err, "nym randomness is zero")
		_, err = idemix.NewNymSignature(one, identityNym, one, ik.Ipk, []byte("msg"), rand.Reader, tr)
		require.ErrorContains(t, err, "nym is the identity")

		// Verification rejects nil and identity nym as defense-in-depth.
		sig := &NymSignature{
			ProofC:     one.Bytes(),
			ProofSSk:   one.Bytes(),
			ProofSRNym: one.Bytes(),
			Nonce:      one.Bytes(),
		}
		err = sig.Ver(identityNym, ik.Ipk, []byte("msg"), curve, tr)
		require.ErrorContains(t, err, "nym is the identity")

		err = sig.Ver(nil, ik.Ipk, []byte("msg"), curve, tr)
		require.ErrorContains(t, err, "nil nym")
	})

	t.Run("credrequest_rejects_zero_sk_and_identity_nym", func(t *testing.T) {
		nonce := make([]byte, curve.ScalarByteSize)
		_, err := rand.Read(nonce)
		require.NoError(t, err)

		_, err = idemix.NewCredRequest(curve.NewZrFromInt(0), nonce, ik.Ipk, rand.Reader, tr)
		require.ErrorContains(t, err, "invalid user secret key: zero")

		// Even with a raw CredRequest carrying Nym = O, Check rejects it.
		one := curve.NewZrFromInt(1)
		req := &CredRequest{
			Nym:         tr.G1ToProto(curve.NewG1()),
			IssuerNonce: nonce,
			ProofC:      one.Bytes(),
			ProofS:      one.Bytes(),
		}
		err = req.Check(ik.Ipk, curve, tr)
		require.Error(t, err)

		// Credential verification rejects zero user secret key.
		err = (&Credential{}).Ver(curve.NewZrFromInt(0), ik.Ipk, curve, tr)
		require.ErrorContains(t, err, "invalid user secret key: zero")
	})

	t.Run("issuer_key_from_bytes_validates_sk_and_pk", func(t *testing.T) {
		validBytes, err := proto.Marshal(ik)
		require.NoError(t, err)
		_, err = idemix.NewIssuerKeyFromBytes(validBytes)
		require.NoError(t, err)

		// Zero Isk
		zeroIk := proto.Clone(ik).(*IssuerKey)
		zeroIk.Isk = make([]byte, curve.ScalarByteSize)
		raw, err := proto.Marshal(zeroIk)
		require.NoError(t, err)
		_, err = idemix.NewIssuerKeyFromBytes(raw)
		require.ErrorContains(t, err, "invalid issuer secret key: zero")

		// Mismatched Isk and Ipk
		mismatchIk := proto.Clone(ik).(*IssuerKey)
		mismatchIk.Isk = curve.NewZrFromInt(1).Bytes()
		raw, err = proto.Marshal(mismatchIk)
		require.NoError(t, err)
		_, err = idemix.NewIssuerKeyFromBytes(raw)
		require.ErrorContains(t, err, "does not match public key")

		// Translator bound to a different curve
		wrongTr := &amcl.Gurvy{C: math.Curves[math.BLS12_381]}
		_, err = idemix.NewIssuerKeyFromBytesWithTranslator(validBytes, wrongTr)
		require.ErrorContains(t, err, "does not match curve")
	})

	t.Run("revocation_key_from_bytes_rejects_out_of_range", func(t *testing.T) {
		n := elliptic.P384().Params().N

		_, err := idemix.LongTermRevocationKeyFromBytes(nil)
		require.Error(t, err)

		_, err = idemix.LongTermRevocationKeyFromBytes(make([]byte, 48))
		require.ErrorContains(t, err, "out of range")

		_, err = idemix.LongTermRevocationKeyFromBytes(n.Bytes())
		require.ErrorContains(t, err, "out of range")

		nPlusOne := new(big.Int).Add(n, big.NewInt(1))
		_, err = idemix.LongTermRevocationKeyFromBytes(nPlusOne.Bytes())
		require.ErrorContains(t, err, "out of range")

		_, err = idemix.LongTermRevocationKeyFromBytes(make([]byte, 49))
		require.Error(t, err)
	})

	t.Run("make_nym_from_bytes_rejects_zero_rnd_and_identity_pk", func(t *testing.T) {
		validEcp := tr.G1ToProto(curve.GenG1)
		raw := append(make([]byte, curve.ScalarByteSize), validEcp.X...)
		raw = append(raw, validEcp.Y...)
		_, _, err := idemix.MakeNymFromBytes(raw)
		require.ErrorContains(t, err, "zero")

		idEcp := tr.G1ToProto(curve.NewG1())
		raw = append(curve.NewZrFromInt(1).Bytes(), idEcp.X...)
		raw = append(raw, idEcp.Y...)
		_, _, err = idemix.MakeNymFromBytes(raw)
		require.Error(t, err)
	})

	t.Run("gurvy_translator_rejects_identity_g1_and_g2", func(t *testing.T) {
		_, err := tr.G1FromProto(tr.G1ToProto(curve.NewG1()))
		require.Error(t, err)

		_, err = tr.G2FromProto(tr.G2ToProto(curve.NewG2()))
		require.Error(t, err)
	})

	t.Run("make_nym_and_new_signature_reject_degenerate_inputs", func(t *testing.T) {
		zero := curve.NewZrFromInt(0)
		one := curve.NewZrFromInt(1)

		_, _, err := idemix.MakeNym(nil, ik.Ipk, rand.Reader, tr)
		require.EqualError(t, err, "invalid user secret key: zero")
		_, _, err = idemix.MakeNym(zero, ik.Ipk, rand.Reader, tr)
		require.EqualError(t, err, "invalid user secret key: zero")

		cred := &Credential{}
		cri := &CredentialRevocationInformation{RevocationAlg: int32(ALG_NO_REVOCATION)}
		disc := []byte{0, 0, 0, 0}

		_, _, err = idemix.NewSignature(cred, zero, curve.GenG1, one, ik.Ipk, disc, []byte("msg"), 3, 2, cri, rand.Reader, tr, bccsp.Standard, nil)
		require.ErrorContains(t, err, "user secret key is zero")
		_, _, err = idemix.NewSignature(cred, one, curve.GenG1, zero, ik.Ipk, disc, []byte("msg"), 3, 2, cri, rand.Reader, tr, bccsp.Standard, nil)
		require.ErrorContains(t, err, "nym randomness is zero")
		_, _, err = idemix.NewSignature(cred, one, curve.NewG1(), one, ik.Ipk, disc, []byte("msg"), 3, 2, cri, rand.Reader, tr, bccsp.Standard, nil)
		require.ErrorContains(t, err, "nym is the identity")
	})
}
