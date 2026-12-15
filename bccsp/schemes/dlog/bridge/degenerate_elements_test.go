/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package bridge_test

import (
	"crypto/rand"
	"testing"

	"github.com/IBM/idemix/bccsp/schemes/dlog/bridge"
	idemix "github.com/IBM/idemix/bccsp/schemes/dlog/crypto"
	"github.com/IBM/idemix/bccsp/schemes/dlog/crypto/translator/amcl"
	math "github.com/IBM/mathlib"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBridgeDegenerateElementsRejected(t *testing.T) {
	curve := math.Curves[math.BN254]
	tr := &amcl.Gurvy{C: curve}
	user := &bridge.User{
		Idemix:     &idemix.Idemix{Curve: curve, Translator: tr},
		Translator: tr,
	}

	_, err := user.NewKeyFromBytes(make([]byte, curve.ScalarByteSize))
	require.EqualError(t, err, "invalid user secret key: zero")

	idEcp := tr.G1ToProto(curve.NewG1())
	_, err = user.NewPublicNymFromBytes(append(idEcp.X, idEcp.Y...))
	require.Error(t, err)

	// bridge.Issuer constructed with Idemix.Translator == nil must still validate via Issuer.Translator.
	issuer := &bridge.Issuer{
		Idemix:     &idemix.Idemix{Curve: curve},
		Translator: tr,
	}
	attrs := []string{"OU", "Role", "EnrollmentID", "RevocationHandle"}
	ik, err := (&idemix.Idemix{Curve: curve, Translator: tr}).NewIssuerKey(attrs, rand.Reader, tr)
	require.NoError(t, err)

	validRaw, err := proto.Marshal(ik)
	require.NoError(t, err)
	_, err = issuer.NewKeyFromBytes(validRaw, attrs)
	require.NoError(t, err)

	mismatchIk := proto.Clone(ik).(*idemix.IssuerKey)
	mismatchIk.Isk = curve.NewZrFromInt(1).Bytes()
	mismatchRaw, err := proto.Marshal(mismatchIk)
	require.NoError(t, err)
	_, err = issuer.NewKeyFromBytes(mismatchRaw, attrs)
	require.ErrorContains(t, err, "does not match public key")
}
