/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package aries

import (
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/IBM/idemix/bbs"
	"github.com/IBM/idemix/bccsp/types"
	math "github.com/IBM/mathlib"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDegenerateElementsRejected(t *testing.T) {
	curve := math.Curves[math.BLS12_381_BBS_GURVY]
	issuer := &Issuer{Curve: curve}
	attrs := []string{"OU", "Role", "EnrollmentID", "RevocationHandle"}
	isk, err := issuer.NewKey(attrs)
	require.NoError(t, err)
	ipk := isk.Public().(*IssuerPublicKey)

	t.Run("nym_import_rejects_identity_and_zero_rnd", func(t *testing.T) {
		user := &User{Curve: curve, Rng: rand.Reader, UserSecretKeyIndex: 0}

		_, err := user.NewPublicNymFromBytes(curve.NewG1().Bytes())
		require.EqualError(t, err, "invalid nym: identity")

		// Zero randomness with valid G1 point
		raw := append(make([]byte, curve.ScalarByteSize), curve.GenG1.Bytes()...)
		_, _, err = user.NewNymFromBytes(raw)
		require.EqualError(t, err, "invalid nym randomness: zero")

		// Valid randomness with identity G1 point
		raw = append(curve.NewZrFromInt(1).Bytes(), curve.NewG1().Bytes()...)
		_, _, err = user.NewNymFromBytes(raw)
		require.EqualError(t, err, "invalid nym: identity")

		// MakeNym rejects nil and zero user secret keys.
		_, _, err = user.MakeNym(nil, ipk)
		require.EqualError(t, err, "invalid user secret key: zero")
		_, _, err = user.MakeNym(curve.NewZrFromInt(0), ipk)
		require.EqualError(t, err, "invalid user secret key: zero")
	})

	t.Run("nymsigner_rejects_identity_nym", func(t *testing.T) {
		ns := &NymSigner{Curve: curve, Rng: rand.Reader, UserSecretKeyIndex: 0}
		zero := curve.NewZrFromInt(0)
		one := curve.NewZrFromInt(1)
		identityNym := curve.NewG1()

		// Sign rejects zero sk, zero RNym, and identity Nym.
		_, err := ns.Sign(zero, curve.GenG1, one, ipk, []byte("msg"))
		require.EqualError(t, err, "invalid user secret key: zero")
		_, err = ns.Sign(one, curve.GenG1, zero, ipk, []byte("msg"))
		require.EqualError(t, err, "invalid nym randomness: zero")
		_, err = ns.Sign(one, identityNym, one, ipk, []byte("msg"))
		require.EqualError(t, err, "invalid nym: identity")

		// Even with a raw proof crafted for Nym = O, Verify rejects the identity pseudonym.
		rawSig, err := proto.Marshal(&NymSignature{
			MainSignature: bbs.NewProofG1(curve.GenG1, []*math.Zr{one, one}).ToBytes(),
			Nonce:         one.Bytes(),
		})
		require.NoError(t, err)

		err = ns.Verify(ipk, identityNym, rawSig, []byte("msg"), 0)
		require.EqualError(t, err, "invalid nym: identity")
	})

	t.Run("cred_and_credrequest_reject_zero_sk", func(t *testing.T) {
		cr := &CredRequest{Curve: curve, UserSecretKeyIndex: 0}
		_, _, err := cr.Blind(curve.NewZrFromInt(0), ipk, []byte("nonce"))
		require.EqualError(t, err, "invalid user secret key: zero")

		cred := &Cred{Curve: curve, UserSecretKeyIndex: 0}
		err = cred.Verify(curve.NewZrFromInt(0), ipk, nil, nil)
		require.EqualError(t, err, "invalid user secret key: zero")
	})

	t.Run("smartcard_rejects_identity_B_and_nymEid", func(t *testing.T) {
		sc := &Smartcard{
			H0:    ipk.PKwG.H0,
			H1:    ipk.PKwG.H[0],
			H2:    ipk.PKwG.H[smartcardEidIndex],
			Curve: curve,
		}
		validNymEid := ipk.PKwG.H0.Mul(curve.NewZrFromInt(7))
		xHat := curve.NewZrFromInt(11)
		rHat := curve.NewZrFromInt(13)
		bPrime := sc.H0.Mul2(rHat, sc.H1, xHat)

		// Craft proof with B = O (identity) that satisfies H0^rHat * H1^xHat == B' + c*O.
		proof := make([]byte, 16)
		proof = append(proof, curve.NewG1().Bytes()...)
		proof = append(proof, bPrime.Bytes()...)
		proof = append(proof, xHat.Bytes()...)
		proof = append(proof, rHat.Bytes()...)

		err := sc.NymVerify(proof, validNymEid, []byte("msg"))
		require.EqualError(t, err, "invalid proof: B is the identity")

		// Identity nymEid must also be rejected.
		err = sc.NymVerify(proof, curve.NewG1(), []byte("msg"))
		require.EqualError(t, err, "invalid nym eid: identity")
	})

	t.Run("blind_sign_rejects_identity_commitment_and_proof_commitment_mismatch", func(t *testing.T) {
		nonce := []byte("nonce-1234")
		bitmap := []bool{true, false, false, false, false}

		// (1) Identity commitment C = O
		zrsZero := make([]*math.Zr, len(attrs)+1)
		zrsZero[0] = curve.NewZrFromInt(0)
		bm, err := BlindMessagesZr(zrsZero, ipk.PK, 1, nonce, curve)
		require.NoError(t, err)

		// Replace C with identity and re-check VerifyBlinding & BlindSign
		err = VerifyBlinding(bitmap, curve.NewG1(), bm.PoK, ipk.PK, nonce, curve)
		require.ErrorContains(t, err, "commitment is the identity")

		_, err = BlindSign(
			[]*bbs.SignatureMessage{{FR: curve.NewZrFromInt(1), Idx: 1}},
			len(attrs)+1,
			curve.NewG1(),
			isk.(*IssuerSecretKey).SK.FR.Bytes(),
			curve,
		)
		require.ErrorContains(t, err, "commitment is the identity")

		// (2) Mismatched bmProof.C vs bmProof.ProofC.Commitment (ZKP soundness bypass)
		// Pick an arbitrary commitment without knowing its opening, fix challenge using bmProof.C,
		// then compute ProofC.Commitment to satisfy ProofC.Verify.
		arbitraryCommit := curve.GenG1.Mul(curve.NewZrFromInt(42))
		fakePoKC := curve.GenG1.Mul(curve.NewZrFromInt(99))

		challengeBytes := append([]byte{}, arbitraryCommit.Bytes()...)
		challengeBytes = append(challengeBytes, fakePoKC.Bytes()...)
		challengeBytes = append(challengeBytes, nonce...)
		challenge := bbs.FrFromOKM(challengeBytes, curve)

		s0 := curve.NewZrFromInt(3)
		s1 := curve.NewZrFromInt(5)
		// ProofG1.Verify checks: H0*s0 + H[0]*s1 + C*challenge == ProofC.Commitment
		forgedInnerCommit := ipk.PKwG.H0.Mul2(s0, ipk.PKwG.H[0], s1)
		forgedInnerCommit.Add(arbitraryCommit.Mul(challenge))

		forgedPoK := &POKOfBlindedMessages{
			C:      fakePoKC,
			ProofC: bbs.NewProofG1(forgedInnerCommit, []*math.Zr{s0, s1}),
		}

		err = VerifyBlinding(bitmap, arbitraryCommit, forgedPoK, ipk.PK, nonce, curve)
		require.ErrorContains(t, err, "proof commitment mismatch")

		// VerifyProof directly and ParseBlindedMessages also reject the mismatch.
		err = forgedPoK.VerifyProof(bitmap, arbitraryCommit, challenge, ipk.PK)
		require.ErrorContains(t, err, "proof commitment mismatch")

		forgedBM := &BlindedMessages{C: arbitraryCommit, PoK: forgedPoK}
		_, err = ParseBlindedMessages(forgedBM.Bytes(), curve)
		require.ErrorContains(t, err, "proof commitment mismatch")
	})

	t.Run("revocation_key_from_bytes_rejects_out_of_range", func(t *testing.T) {
		rev := &RevocationAuthority{Curve: curve, Rng: rand.Reader}
		n := elliptic.P384().Params().N

		_, err := rev.NewKeyFromBytes(nil)
		require.Error(t, err)

		_, err = rev.NewKeyFromBytes(make([]byte, 48))
		require.ErrorContains(t, err, "out of range")

		_, err = rev.NewKeyFromBytes(n.Bytes())
		require.ErrorContains(t, err, "out of range")

		nPlusOne := new(big.Int).Add(n, big.NewInt(1))
		_, err = rev.NewKeyFromBytes(nPlusOne.Bytes())
		require.ErrorContains(t, err, "out of range")

		_, err = rev.NewKeyFromBytes(make([]byte, 49))
		require.Error(t, err)

		// Valid short-encoded key (leading zero byte omitted by big.Int.Bytes())
		k, err := rev.NewKeyFromBytes([]byte{0x01})
		require.NoError(t, err)
		require.Equal(t, int64(1), k.D.Int64()) //nolint:staticcheck
	})

	t.Run("signer_audit_rejects_identity_nyms", func(t *testing.T) {
		signer := &Signer{Curve: curve, Rng: rand.Reader}
		identityBytes := curve.NewG1().Bytes()

		err := signer.AuditNymEid(ipk, 2, 0, identityBytes, "alice", curve.NewZrFromInt(1), types.AuditExpectEidNym)
		require.EqualError(t, err, "invalid nym eid: identity")

		err = signer.AuditNymRh(ipk, 3, 0, identityBytes, "1234", curve.NewZrFromInt(1), types.AuditExpectEidNymRhNym)
		require.EqualError(t, err, "invalid rh nym: identity")

		sigBytes, err := proto.Marshal(&Signature{NymEid: identityBytes, NymRh: identityBytes})
		require.NoError(t, err)

		err = signer.AuditNymEid(ipk, 2, 0, sigBytes, "alice", curve.NewZrFromInt(1), types.AuditExpectSignature)
		require.EqualError(t, err, "invalid nym eid: identity")

		err = signer.AuditNymRh(ipk, 3, 0, sigBytes, "1234", curve.NewZrFromInt(1), types.AuditExpectSignature)
		require.EqualError(t, err, "invalid rh nym: identity")
	})

	t.Run("signer_sign_rejects_degenerate_sk_nym_and_rnym", func(t *testing.T) {
		signer := &Signer{Curve: curve, Rng: rand.Reader}
		zero := curve.NewZrFromInt(0)
		one := curve.NewZrFromInt(1)
		hiddenAttrs := []types.IdemixAttribute{
			{Type: types.IdemixHiddenAttribute},
			{Type: types.IdemixHiddenAttribute},
			{Type: types.IdemixHiddenAttribute},
			{Type: types.IdemixHiddenAttribute},
		}

		_, _, err := signer.Sign(nil, nil, curve.GenG1, one, ipk, hiddenAttrs, []byte("msg"), 3, 2, nil, types.Standard, nil)
		require.EqualError(t, err, "invalid user secret key: zero")
		_, _, err = signer.Sign(nil, zero, curve.GenG1, one, ipk, hiddenAttrs, []byte("msg"), 3, 2, nil, types.Standard, nil)
		require.EqualError(t, err, "invalid user secret key: zero")
		_, _, err = signer.Sign(nil, one, curve.GenG1, nil, ipk, hiddenAttrs, []byte("msg"), 3, 2, nil, types.Standard, nil)
		require.EqualError(t, err, "invalid nym randomness: zero")
		_, _, err = signer.Sign(nil, one, curve.GenG1, zero, ipk, hiddenAttrs, []byte("msg"), 3, 2, nil, types.Standard, nil)
		require.EqualError(t, err, "invalid nym randomness: zero")
		_, _, err = signer.Sign(nil, one, nil, one, ipk, hiddenAttrs, []byte("msg"), 3, 2, nil, types.Standard, nil)
		require.EqualError(t, err, "invalid nym: identity")
		_, _, err = signer.Sign(nil, one, curve.NewG1(), one, ipk, hiddenAttrs, []byte("msg"), 3, 2, nil, types.Standard, nil)
		require.EqualError(t, err, "invalid nym: identity")
	})
}
