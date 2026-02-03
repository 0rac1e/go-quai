// Package secp256k1 provides secp256k1 elliptic curve operations.
// This is a pure Go implementation using decred/dcrd/dcrec/secp256k1.
package secp256k1

import (
	"crypto/elliptic"
	"errors"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	decred_ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

var (
	ErrInvalidMsgLen       = errors.New("invalid message length, need 32 bytes")
	ErrInvalidSignatureLen = errors.New("invalid signature length")
	ErrInvalidRecoveryID   = errors.New("invalid signature recovery id")
	ErrInvalidKey          = errors.New("invalid private key")
	ErrInvalidPubkey       = errors.New("invalid public key")
	ErrSignFailed          = errors.New("signing failed")
	ErrRecoverFailed       = errors.New("recovery failed")
)

const (
	SignatureLength  = 65
	RecoveryIDOffset = 64
)

func Sign(msg []byte, seckey []byte) ([]byte, error) {
	if len(msg) != 32 {
		return nil, ErrInvalidMsgLen
	}
	if len(seckey) != 32 {
		return nil, ErrInvalidKey
	}

	var priv secp256k1.PrivateKey
	if overflow := priv.Key.SetByteSlice(seckey); overflow || priv.Key.IsZero() {
		return nil, ErrInvalidKey
	}
	defer priv.Zero()

	sig := decred_ecdsa.SignCompact(&priv, msg, false)
	v := sig[0] - 27
	copy(sig, sig[1:])
	sig[RecoveryIDOffset] = v
	return sig, nil
}

func RecoverPubkey(msg []byte, sig []byte) ([]byte, error) {
	if len(msg) != 32 {
		return nil, ErrInvalidMsgLen
	}
	if len(sig) != SignatureLength {
		return nil, ErrInvalidSignatureLen
	}

	btcsig := make([]byte, SignatureLength)
	btcsig[0] = sig[RecoveryIDOffset] + 27
	copy(btcsig[1:], sig)

	pub, _, err := decred_ecdsa.RecoverCompact(btcsig, msg)
	if err != nil {
		return nil, ErrRecoverFailed
	}
	return pub.SerializeUncompressed(), nil
}

func VerifySignature(pubkey, msg, signature []byte) bool {
	if len(signature) != 64 {
		return false
	}
	var r, s secp256k1.ModNScalar
	if r.SetByteSlice(signature[:32]) {
		return false
	}
	if s.SetByteSlice(signature[32:]) {
		return false
	}
	sig := decred_ecdsa.NewSignature(&r, &s)
	key, err := secp256k1.ParsePubKey(pubkey)
	if err != nil {
		return false
	}
	if s.IsOverHalfOrder() {
		return false
	}
	return sig.Verify(msg, key)
}

func DecompressPubkey(pubkey []byte) (x, y *big.Int) {
	if len(pubkey) != 33 {
		return nil, nil
	}
	key, err := secp256k1.ParsePubKey(pubkey)
	if err != nil {
		return nil, nil
	}
	return key.X(), key.Y()
}

func CompressPubkey(x, y *big.Int) []byte {
	var xVal, yVal secp256k1.FieldVal
	xVal.SetByteSlice(x.Bytes())
	yVal.SetByteSlice(y.Bytes())
	return secp256k1.NewPublicKey(&xVal, &yVal).SerializeCompressed()
}

func S256() elliptic.Curve {
	return btCurve{secp256k1.S256()}
}

type btCurve struct {
	*secp256k1.KoblitzCurve
}

func (curve btCurve) Marshal(x, y *big.Int) []byte {
	byteLen := (curve.Params().BitSize + 7) / 8
	ret := make([]byte, 1+2*byteLen)
	ret[0] = 4
	x.FillBytes(ret[1 : 1+byteLen])
	y.FillBytes(ret[1+byteLen : 1+2*byteLen])
	return ret
}

func (curve btCurve) Unmarshal(data []byte) (x, y *big.Int) {
	byteLen := (curve.Params().BitSize + 7) / 8
	if len(data) != 1+2*byteLen {
		return nil, nil
	}
	if data[0] != 4 {
		return nil, nil
	}
	x = new(big.Int).SetBytes(data[1 : 1+byteLen])
	y = new(big.Int).SetBytes(data[1+byteLen:])
	return
}
