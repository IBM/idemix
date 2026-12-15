/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package aries

import (
	"errors"
	"fmt"
	"io"

	"github.com/IBM/idemix/bbs"
	"github.com/IBM/idemix/bccsp/types"
	math "github.com/IBM/mathlib"
)

type User struct {
	Curve              *math.Curve
	Rng                io.Reader
	UserSecretKeyIndex int
}

// NewKey generates a new User secret key
func (u *User) NewKey() (*math.Zr, error) {
	r := u.Curve.NewRandomZr(u.Rng)
	for r.IsZero() {
		r = u.Curve.NewRandomZr(u.Rng)
	}

	return r, nil
}

// NewKeyFromBytes converts the passed bytes to a User secret key. It rejects the zero scalar.
func (u *User) NewKeyFromBytes(raw []byte) (*math.Zr, error) {
	if len(raw) != u.Curve.ScalarByteSize {
		return nil, fmt.Errorf("invalid length, expected [%d], got [%d]", u.Curve.ScalarByteSize, len(raw))
	}

	sk, err := u.Curve.NewZrFromBytesCanonical(raw)
	if err != nil {
		return nil, err
	}

	// A zero key is guessable, so the credential alone would let anyone use it.
	if sk.IsZero() {
		return nil, errors.New("invalid user secret key: zero")
	}

	return sk, nil
}

// MakeNym creates a new unlinkable pseudonym
func (u *User) MakeNym(sk *math.Zr, key types.IssuerPublicKey) (*math.G1, *math.Zr, error) {
	ipk, ok := key.(*IssuerPublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("invalid issuer public key, expected *IssuerPublicKey, got [%T]", ipk)
	}

	if sk == nil || sk.IsZero() {
		return nil, nil, errors.New("invalid user secret key: zero")
	}

	// Construct a commitment to the sk
	// Nym = h_0^r \cdot h_1^sk

	rNym := u.Curve.NewRandomZr(u.Rng)
	for rNym.IsZero() {
		rNym = u.Curve.NewRandomZr(u.Rng)
	}

	cb := bbs.NewCommitmentBuilder(2)
	cb.Add(ipk.PKwG.H0, rNym)
	cb.Add(ipk.PKwG.H[u.UserSecretKeyIndex], sk)
	nym := cb.Build()

	return nym, rNym, nil
}

func (u *User) NewNymFromBytes(raw []byte) (*math.G1, *math.Zr, error) {
	if len(raw) != u.Curve.ScalarByteSize+u.Curve.G1ByteSize {
		return nil, nil, fmt.Errorf("invalid length, expected [%d], got [%d]", u.Curve.ScalarByteSize+u.Curve.G1ByteSize, len(raw))
	}

	rnd, err := u.Curve.NewZrFromBytesCanonical(raw[:u.Curve.ScalarByteSize])
	if err != nil {
		return nil, nil, err
	}
	if rnd.IsZero() {
		return nil, nil, errors.New("invalid nym randomness: zero")
	}
	nym, err := u.Curve.NewG1FromBytes(raw[u.Curve.ScalarByteSize:])
	if err != nil {
		return nil, nil, err
	}
	if nym.IsInfinity() {
		return nil, nil, errors.New("invalid nym: identity")
	}

	return nym, rnd, nil
}

// NewPublicNymFromBytes converts the passed bytes to a public nym
func (u *User) NewPublicNymFromBytes(raw []byte) (*math.G1, error) {
	if len(raw) != u.Curve.G1ByteSize {
		return nil, fmt.Errorf("invalid length, expected [%d], got [%d]", u.Curve.G1ByteSize, len(raw))
	}

	nym, err := u.Curve.NewG1FromBytes(raw)
	if err != nil {
		return nil, err
	}
	if nym.IsInfinity() {
		return nil, errors.New("invalid nym: identity")
	}

	return nym, nil
}
