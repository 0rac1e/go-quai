// Copyright 2015 Jeffrey Wilcke, Felix Lange, Gustav Simonsson. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be found in
// the LICENSE file.

// Package secp256k1 wraps the bitcoin secp256k1 C library.
// This package re-exports go-ethereum's secp256k1 implementation for compatibility.
package secp256k1

import (
	"crypto/elliptic"
	"math/big"

	ethsecp "github.com/ethereum/go-ethereum/crypto/secp256k1"
)

// Re-export errors from go-ethereum's secp256k1
var (
	ErrInvalidMsgLen       = ethsecp.ErrInvalidMsgLen
	ErrInvalidSignatureLen = ethsecp.ErrInvalidSignatureLen
	ErrInvalidRecoveryID   = ethsecp.ErrInvalidRecoveryID
	ErrInvalidKey          = ethsecp.ErrInvalidKey
	ErrInvalidPubkey       = ethsecp.ErrInvalidPubkey
	ErrSignFailed          = ethsecp.ErrSignFailed
	ErrRecoverFailed       = ethsecp.ErrRecoverFailed
)

// Sign creates a recoverable ECDSA signature.
// The produced signature is in the 65-byte [R || S || V] format where V is 0 or 1.
//
// The caller is responsible for ensuring that msg cannot be chosen
// directly by an attacker. It is usually preferable to use a cryptographic
// hash function on any input before handing it to this function.
func Sign(msg []byte, seckey []byte) ([]byte, error) {
	return ethsecp.Sign(msg, seckey)
}

// RecoverPubkey returns the public key of the signer.
// msg must be the 32-byte hash of the message to be signed.
// sig must be a 65-byte compact ECDSA signature containing the
// recovery id as the last element.
func RecoverPubkey(msg []byte, sig []byte) ([]byte, error) {
	return ethsecp.RecoverPubkey(msg, sig)
}

// VerifySignature checks that the given pubkey created signature over message.
// The signature should be in [R || S] format.
func VerifySignature(pubkey, msg, signature []byte) bool {
	return ethsecp.VerifySignature(pubkey, msg, signature)
}

// DecompressPubkey parses a public key in the 33-byte compressed format.
// It returns non-nil coordinates if the public key is valid.
func DecompressPubkey(pubkey []byte) (x, y *big.Int) {
	return ethsecp.DecompressPubkey(pubkey)
}

// CompressPubkey encodes a public key to 33-byte compressed format.
func CompressPubkey(x, y *big.Int) []byte {
	return ethsecp.CompressPubkey(x, y)
}

// S256 returns a BitCurve which implements secp256k1.
// This is compatible with elliptic.Curve interface.
func S256() elliptic.Curve {
	return ethsecp.S256()
}
