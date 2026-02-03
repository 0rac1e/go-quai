package types

import (
	"bytes"
	"encoding/binary"
	"io"
	"time"

	btchash "github.com/btcsuite/btcd/chaincfg/chainhash"
	btcdwire "github.com/btcsuite/btcd/wire"
	"github.com/dominant-strategies/go-quai/common"
	"github.com/dominant-strategies/go-quai/params"
	"golang.org/x/crypto/scrypt"
)

// Litecoin scrypt parameters
const (
	scryptN      = 1024
	scryptR      = 1
	scryptP      = 1
	scryptKeyLen = 32
)

// LitecoinHeaderWrapper wraps btcdwire.BlockHeader to implement AuxHeaderData
// Litecoin uses the same wire format as Bitcoin but with scrypt for PoW
type LitecoinHeaderWrapper struct {
	*btcdwire.BlockHeader
}

func NewLitecoinHeaderWrapper(header *btcdwire.BlockHeader) *LitecoinHeaderWrapper {
	return &LitecoinHeaderWrapper{BlockHeader: header}
}

func (ltc *LitecoinHeaderWrapper) BlockHash() common.Hash {
	blockHash := ltc.BlockHeader.BlockHash()
	return common.BytesToHash(blockHash[:]).Reverse()
}

// PowHash computes the scrypt hash used for Litecoin proof-of-work
func (ltc *LitecoinHeaderWrapper) PowHash() common.Hash {
	// Serialize the header to get the 80-byte header
	var buf bytes.Buffer
	ltc.BlockHeader.Serialize(&buf)
	headerBytes := buf.Bytes()

	// Compute scrypt hash with Litecoin parameters
	hash, err := scrypt.Key(headerBytes, headerBytes, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return common.Hash{}
	}

	return common.BytesToHash(hash).Reverse()
}

func (ltc *LitecoinHeaderWrapper) Serialize(wr io.Writer) error {
	return ltc.BlockHeader.Serialize(wr)
}

func (ltc *LitecoinHeaderWrapper) Deserialize(r io.Reader) error {
	ltc.BlockHeader = &btcdwire.BlockHeader{}
	return ltc.BlockHeader.Deserialize(r)
}

func NewLitecoinBlockHeader(version int32, prevBlockHash [32]byte, merkleRootHash [32]byte, timestamp uint32, bits uint32, nonce uint32) *LitecoinHeaderWrapper {
	prevHash := btchash.Hash{}
	copy(prevHash[:], prevBlockHash[:])
	merkleRoot := btchash.Hash{}
	copy(merkleRoot[:], merkleRootHash[:])

	header := &btcdwire.BlockHeader{
		Version:    version,
		PrevBlock:  prevHash,
		MerkleRoot: merkleRoot,
		Timestamp:  time.Unix(int64(timestamp), 0),
		Bits:       bits,
		Nonce:      nonce,
	}
	return &LitecoinHeaderWrapper{BlockHeader: header}
}

func (ltc *LitecoinHeaderWrapper) GetVersion() int32 {
	return ltc.BlockHeader.Version
}

func (ltc *LitecoinHeaderWrapper) GetPrevBlock() [32]byte {
	return [32]byte(ltc.BlockHeader.PrevBlock)
}

func (ltc *LitecoinHeaderWrapper) GetMerkleRoot() [32]byte {
	return [32]byte(ltc.BlockHeader.MerkleRoot)
}

func (ltc *LitecoinHeaderWrapper) GetTimestamp() uint32 {
	return uint32(ltc.BlockHeader.Timestamp.Unix())
}

func (ltc *LitecoinHeaderWrapper) GetBits() uint32 {
	return ltc.BlockHeader.Bits
}

func (ltc *LitecoinHeaderWrapper) GetNonce() uint32 {
	return ltc.BlockHeader.Nonce
}

func (ltc *LitecoinHeaderWrapper) GetNonce64() uint64 {
	// Standard Litecoin headers don't have a 64-bit nonce
	return 0
}

func (ltc *LitecoinHeaderWrapper) GetMixHash() common.Hash {
	// Standard Litecoin headers don't have a mix hash
	return common.Hash{}
}

func (ltc *LitecoinHeaderWrapper) GetHeight() uint32 {
	// Standard Litecoin headers don't include height
	return 0
}

func (ltc *LitecoinHeaderWrapper) GetSealHash() common.Hash {
	// Standard Litecoin headers don't have a seal hash
	return common.Hash{}
}

func (ltc *LitecoinHeaderWrapper) SetNonce(nonce uint32) {
	ltc.BlockHeader.Nonce = nonce
}

func (ltc *LitecoinHeaderWrapper) SetNonce64(nonce uint64) {
	// Standard Litecoin headers don't have a 64-bit nonce, so this is a no-op
}

func (ltc *LitecoinHeaderWrapper) SetMixHash(mixHash common.Hash) {
	// Standard Litecoin headers don't have a mix hash, so this is a no-op
}

func (ltc *LitecoinHeaderWrapper) SetHeight(height uint32) {
	// Standard Litecoin headers don't have a height, so this is a no-op
}

func (ltc *LitecoinHeaderWrapper) Copy() AuxHeaderData {
	copiedHeader := *ltc.BlockHeader
	copiedHeader.Version = ltc.BlockHeader.Version
	copiedHeader.PrevBlock = ltc.BlockHeader.PrevBlock
	copiedHeader.MerkleRoot = ltc.BlockHeader.MerkleRoot
	copiedHeader.Timestamp = ltc.BlockHeader.Timestamp
	copiedHeader.Bits = ltc.BlockHeader.Bits
	copiedHeader.Nonce = ltc.BlockHeader.Nonce
	return &LitecoinHeaderWrapper{BlockHeader: &copiedHeader}
}

// CoinbaseTx functions

func NewLitecoinCoinbaseTx(height uint32, coinbaseOut []byte, auxMerkleRoot common.Hash, signatureTime uint32) []byte {
	// Build coinbase transaction manually to avoid dependency on ltcd wire
	var buf bytes.Buffer

	// Version (4 bytes, little-endian) - Litecoin uses version 2
	binary.Write(&buf, binary.LittleEndian, int32(2))

	// Input count (varint) - always 1 for coinbase
	buf.WriteByte(0x01)

	// Previous output hash (32 bytes of zeros for coinbase)
	buf.Write(make([]byte, 32))

	// Previous output index (4 bytes, 0xffffffff for coinbase)
	binary.Write(&buf, binary.LittleEndian, uint32(0xffffffff))

	// ScriptSig
	scriptSig := BuildCoinbaseScriptSigWithNonce(height, 0, 0, auxMerkleRoot, params.MerkleSize, signatureTime)
	writeVarInt(&buf, uint64(len(scriptSig)))
	buf.Write(scriptSig)

	// Sequence (4 bytes)
	binary.Write(&buf, binary.LittleEndian, uint32(0xffffffff))

	// Append coinbaseOut which contains [output count] [outputs] [locktime]
	buf.Write(coinbaseOut)

	return buf.Bytes()
}

// writeVarInt writes a variable length integer to the writer
func writeVarInt(w *bytes.Buffer, val uint64) {
	if val < 0xfd {
		w.WriteByte(byte(val))
	} else if val <= 0xffff {
		w.WriteByte(0xfd)
		binary.Write(w, binary.LittleEndian, uint16(val))
	} else if val <= 0xffffffff {
		w.WriteByte(0xfe)
		binary.Write(w, binary.LittleEndian, uint32(val))
	} else {
		w.WriteByte(0xff)
		binary.Write(w, binary.LittleEndian, val)
	}
}
