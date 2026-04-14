// circuit_digest.go implements RISC Zero claim digest computation in gnark circuits
package internal

import (
	"fmt"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/hash/sha2"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/uints"
)

// ═══════════════════════════════════════════════════════════════════════════
// RISC Zero Tagged Hashing Constants (SHA-256 of tag strings)
// ═══════════════════════════════════════════════════════════════════════════

// Pre-computed SHA-256 hashes of RISC Zero tag strings
const (
	// SHA-256("risc0.SystemState")
	tagSystemState = "206115a847207c0892e0c0547225df31d02a96eeb395670c31112dff90b421d6"

	// SHA-256("risc0.Output")
	tagOutput = "77eafeb366a78b47747de0d7bb176284085ff5564887009a5be63da32d3559d4"

	// SHA-256("risc0.ReceiptClaim")
	tagReceiptClaim = "cb1fefcd1f2d9a64975cbbbf6e161e2914434b0cbb9960b84df5d717e86b48af"
)

func (c *ExchangeCircuit) serializeJournal(api frontend.API, bf *uints.BinaryField[uints.U32]) []uints.U8 {
	var buffer []uints.U8

	// 1. in_coin vector (length + data)
	buffer = append(buffer, serializeVecU64(api, bf, c.InCoin)...)

	// 2. in_energy vector
	buffer = append(buffer, serializeVecU64(api, bf, c.InEnergy)...)

	// 3. out_coin vector
	buffer = append(buffer, serializeVecU64(api, bf, c.OutCoin)...)

	// 4. out_energy vector
	buffer = append(buffer, serializeVecU64(api, bf, c.OutEnergy)...)

	return buffer
}

// serializeVecU64 serializes a Vec<u64> in bincode format
// Format: length (u32, LE) || element0 (u64, LE) || element1 (u64, LE) || ...
func serializeVecU64(api frontend.API, bf *uints.BinaryField[uints.U32], vec []frontend.Variable) []uints.U8 {
	var buffer []uints.U8

	// Length as u32 (4 bytes, little-endian)
	length := len(vec)
	buffer = append(buffer, u32ToBytes(api, bf, length)...)

	// Each element as u64 (8 bytes, little-endian)
	for _, val := range vec {
		buffer = append(buffer, u64ToBytes(api, bf, val)...)
	}

	return buffer
}

// u32ToBytes converts a value to u32 little-endian bytes
func u32ToBytes(api frontend.API, bf *uints.BinaryField[uints.U32], val interface{}) []uints.U8 {
	var value frontend.Variable
	switch v := val.(type) {
	case int:
		value = frontend.Variable(v)
	case frontend.Variable:
		value = v
	default:
		value = frontend.Variable(0)
	}

	// Convert to 32-bit binary (little-endian)
	bits := api.ToBinary(value, 32)

	result := make([]uints.U8, 4)
	for i := 0; i < 4; i++ {
		// Extract 8 bits for byte i
		var byteBits [8]frontend.Variable
		for j := 0; j < 8; j++ {
			byteBits[j] = bits[i*8+j]
		}
		byteVal := api.FromBinary(byteBits[:]...)
		result[i] = bf.ByteValueOf(byteVal)
	}

	return result
}

// u64ToBytes converts a value to u64 little-endian bytes
func u64ToBytes(api frontend.API, bf *uints.BinaryField[uints.U32], val frontend.Variable) []uints.U8 {
	// For values fitting in 32 bits, use low 32 bits + zero high 32 bits
	// This matches RISC Zero's encoding for small u64 values

	bits := api.ToBinary(val, 64)

	result := make([]uints.U8, 8)
	for i := 0; i < 8; i++ {
		var byteBits [8]frontend.Variable
		for j := 0; j < 8; j++ {
			byteBits[j] = bits[i*8+j]
		}
		byteVal := api.FromBinary(byteBits[:]...)
		result[i] = bf.ByteValueOf(byteVal)
	}

	return result
}

// u16ToBytes converts a value to u16 little-endian bytes
func u16ToBytes(api frontend.API, bf *uints.BinaryField[uints.U32], val uint16) []uints.U8 {
	return []uints.U8{
		bf.ByteValueOf(val & 0xFF),
		bf.ByteValueOf((val >> 8) & 0xFF),
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// SHA-256 Tagged Hashing
// ═══════════════════════════════════════════════════════════════════════════

// sha256ConstantTag returns the pre-computed SHA-256 hash of a tag string as U8 array
func sha256ConstantTag(api frontend.API, bf *uints.BinaryField[uints.U32], tag string) []uints.U8 {
	var hashHex string
	switch tag {
	case "SystemState":
		hashHex = tagSystemState
	case "Output":
		hashHex = tagOutput
	case "ReceiptClaim":
		hashHex = tagReceiptClaim
	default:
		panic(fmt.Sprintf("unknown tag: %s", tag))
	}

	// Convert hex string to U8 array
	result := make([]uints.U8, 32)
	for i := 0; i < 32; i++ {
		var byteVal uint8
		fmt.Sscanf(hashHex[i*2:i*2+2], "%02x", &byteVal)
		result[i] = bf.ByteValueOf(byteVal)
	}
	return result
}

// computeSHA256 hashes bytes using SHA-256
func computeSHA256(api frontend.API, data []uints.U8) []uints.U8 {
	hasher, err := sha2.New(api)
	if err != nil {
		panic(fmt.Sprintf("failed to create SHA-256 hasher: %v", err))
	}

	hasher.Write(data)
	return hasher.Sum()
}

// ═══════════════════════════════════════════════════════════════════════════
// RISC Zero Digest Computation
// ═══════════════════════════════════════════════════════════════════════════

// computeSystemStateDigest computes SHA-256(tag || merkle_root || pc || down_count)
func (c *ExchangeCircuit) computeSystemStateDigest(
	api frontend.API,
	bf *uints.BinaryField[uints.U32],
	pc frontend.Variable,
	merkleRoot [32]frontend.Variable,
) []uints.U8 {
	var buffer []uints.U8

	// Tag (32 bytes)
	tag := sha256ConstantTag(api, bf, "SystemState")
	buffer = append(buffer, tag...)

	// Merkle root (32 bytes) - already bytes from receipt
	for i := 0; i < 32; i++ {
		buffer = append(buffer, bf.ByteValueOf(merkleRoot[i]))
	}

	// PC (u32, 4 bytes, little-endian)
	buffer = append(buffer, u32ToBytes(api, bf, pc)...)

	// down_count = 1 (u16, 2 bytes, little-endian)
	buffer = append(buffer, u16ToBytes(api, bf, 1)...)

	// Hash and convert to RISC Zero digest format
	digest := computeSHA256(api, buffer)
	return toRisc0DigestFormat(api, bf, digest)
}

// computeOutputDigest computes SHA-256(tag || journal_digest || assumptions_digest || down_count)
func (c *ExchangeCircuit) computeOutputDigest(
	api frontend.API,
	bf *uints.BinaryField[uints.U32],
	journalDigest []uints.U8,
) []uints.U8 {
	var buffer []uints.U8

	// Tag (32 bytes)
	tag := sha256ConstantTag(api, bf, "Output")
	buffer = append(buffer, tag...)

	// Journal digest (32 bytes)
	buffer = append(buffer, journalDigest...)

	// Assumptions digest (32 bytes, all zeros)
	for i := 0; i < 32; i++ {
		buffer = append(buffer, bf.ByteValueOf(0))
	}

	// down_count = 2 (u16, 2 bytes, little-endian)
	buffer = append(buffer, u16ToBytes(api, bf, 2)...)

	digest := computeSHA256(api, buffer)
	return toRisc0DigestFormat(api, bf, digest)
}

// computeClaimDigest computes the RISC Zero claim digest
func (c *ExchangeCircuit) computeClaimDigest(
	api frontend.API,
	bf *uints.BinaryField[uints.U32],
	preDigest, postDigest, outputDigest []uints.U8,
) []uints.U8 {
	var buffer []uints.U8

	// Tag (32 bytes)
	tag := sha256ConstantTag(api, bf, "ReceiptClaim")
	buffer = append(buffer, tag...)

	// Input digest (32 bytes, all zeros)
	for i := 0; i < 32; i++ {
		buffer = append(buffer, bf.ByteValueOf(0))
	}

	// Pre-state digest (32 bytes)
	buffer = append(buffer, preDigest...)

	// Post-state digest (32 bytes)
	buffer = append(buffer, postDigest...)

	// Output digest (32 bytes)
	buffer = append(buffer, outputDigest...)

	// sys_exit (u32, 4 bytes, little-endian)
	buffer = append(buffer, u32ToBytes(api, bf, c.SysExit)...)

	// user_exit (u32, 4 bytes, little-endian)
	buffer = append(buffer, u32ToBytes(api, bf, c.UserExit)...)

	// down_count = 4 (u16, 2 bytes, little-endian)
	buffer = append(buffer, u16ToBytes(api, bf, 4)...)

	digest := computeSHA256(api, buffer)
	return toRisc0DigestFormat(api, bf, digest)
}

// toRisc0DigestFormat converts SHA-256 output to RISC Zero's internal format
// RISC Zero converts bytes → u32 words (LE) → bytes (LE), which is a no-op for bytes
func toRisc0DigestFormat(api frontend.API, bf *uints.BinaryField[uints.U32], digest []uints.U8) []uints.U8 {
	// This is essentially a no-op for byte arrays
	// RISC Zero does: bytes → [u32; 8] → bytes, which preserves the byte order
	return digest
}

// ═══════════════════════════════════════════════════════════════════════════
// Digest Splitting (c0, c1 extraction)
// ═══════════════════════════════════════════════════════════════════════════

// splitDigest splits a 32-byte digest into c0 (low 128 bits) and c1 (high 128 bits)
// following RISC Zero's split_digest algorithm
func splitDigest(api frontend.API, bf *uints.BinaryField[uints.U32], digest []uints.U8) ([16]uints.U8, [16]uints.U8) {
	var c0, c1 [16]uints.U8

	// RISC Zero algorithm:
	// 1. Reverse entire digest (little-endian → big-endian interpretation)
	// 2. Split: first 16 bytes → c1, second 16 bytes → c0

	// Reverse digest
	reversed := make([]uints.U8, 32)
	for i := 0; i < 32; i++ {
		reversed[i] = digest[31-i]
	}

	// Split: first half → c1 (high), second half → c0 (low)
	for i := 0; i < 16; i++ {
		c1[i] = reversed[i]    // Bytes [31, 30, ..., 17, 16]
		c0[i] = reversed[i+16] // Bytes [15, 14, ..., 1, 0]
	}

	return c0, c1
}

// bytesToBN254Field converts 16 bytes (128-bit big-endian) to BN254 scalar field element
func bytesToBN254Field(
	api frontend.API,
	f *emulated.Field[sw_bn254.ScalarField],
	bytes [16]uints.U8,
) emulated.Element[sw_bn254.ScalarField] {
	// Convert bytes to bits (little-endian bit order for FromBits)
	var bits []frontend.Variable

	// Process bytes from last to first (to get little-endian bit order)
	for i := 15; i >= 0; i-- {
		byteVal := bytes[i].Val
		byteBits := api.ToBinary(byteVal, 8)
		// Add bits LSB first
		for j := 0; j < 8; j++ {
			bits = append(bits, byteBits[j])
		}
	}

	// Convert bits to field element
	return *f.FromBits(bits...)
}

// ═══════════════════════════════════════════════════════════════════════════
// Main Verification Function
// ═══════════════════════════════════════════════════════════════════════════

// bindRISC0PublicInputs computes the RISC Zero claim digest and binds it to
// the public inputs from the Circom circuit (c0, c1)
func (c *ExchangeCircuit) bindRISC0PublicInputs(api frontend.API) error {
	// During circuit compilation, RISC0 proof data may not be available
	// Only verify when proof and public inputs are present
	if len(c.RISC0PublicInputs.Public) == 0 {
		// Skip verification during compilation - no actual proof data available
		return nil
	}

	// Create binary field for byte operations
	bf, err := uints.New[uints.U32](api)
	if err != nil {
		return fmt.Errorf("failed to create binary field: %w", err)
	}

	// Step 0: Verify participant count matches circuit size
	api.AssertIsEqual(len(c.InCoin), c.N)
	api.AssertIsEqual(len(c.InEnergy), c.N)
	api.AssertIsEqual(len(c.OutCoin), c.N)
	api.AssertIsEqual(len(c.OutEnergy), c.N)

	// Note: RISC0PublicInputs.Public should have exactly 5 elements
	// [control_id_low, control_id_high, c0, c1, control_root]
	// This is enforced by initialization in NewExchangeCircuit and witness assignment

	// Step 1: Serialize and hash journal
	// The journal contains the witness values (InCoin, InEnergy, OutCoin, OutEnergy)
	// which must match what RISC Zero computed and committed
	journalBytes := c.serializeJournal(api, bf)
	journalDigest := computeSHA256(api, journalBytes)

	// Step 2: Compute component digests
	preDigest := c.computeSystemStateDigest(api, bf, c.PrePC, c.PreMerkleRoot)
	postDigest := c.computeSystemStateDigest(api, bf, c.PostPC, c.PostMerkleRoot)
	outputDigest := c.computeOutputDigest(api, bf, journalDigest)
	claimDigest := c.computeClaimDigest(api, bf, preDigest, postDigest, outputDigest)

	// Step 3: Split digest into c0, c1
	c0Bytes, c1Bytes := splitDigest(api, bf, claimDigest)

	// Step 4: Convert to BN254 field elements
	f, err := emulated.NewField[sw_bn254.ScalarField](api)
	if err != nil {
		return fmt.Errorf("failed to create BN254 field: %w", err)
	}

	c0Field := bytesToBN254Field(api, f, c0Bytes)
	c1Field := bytesToBN254Field(api, f, c1Bytes)

	// Step 5: Assert match RISC Zero public inputs
	// RISC0PublicInputs structure: [control_id_low, control_id_high, c0, c1, control_root]
	// Indices 2 and 3 contain the claim digest components (c0, c1) that bind the witness
	// to what RISC Zero actually computed and committed to the journal
	f.AssertIsEqual(&c0Field, &c.RISC0PublicInputs.Public[2])
	f.AssertIsEqual(&c1Field, &c.RISC0PublicInputs.Public[3])

	return nil
}
