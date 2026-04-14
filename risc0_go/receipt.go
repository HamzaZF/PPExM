// Package risc0_go provides Go integration with RISC Zero zkVM.
//
// This package handles receipt parsing, claim digest computation, and
// integration with the Circom proof generation workflow.
package risc0_go

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// ═══════════════════════════════════════════════════════════════════════════
// RISC Zero Receipt Data Structures
// ═══════════════════════════════════════════════════════════════════════════

// Receipt represents a RISC Zero zkVM receipt
type Receipt struct {
	Inner   InnerReceipt `json:"inner"`
	Journal Journal      `json:"journal"`
}

// InnerReceipt can be Succinct or Fake (for testing)
type InnerReceipt struct {
	Succinct *SuccinctReceipt `json:"Succinct,omitempty"`
	Fake     *FakeReceipt     `json:"Fake,omitempty"`
}

// SuccinctReceipt contains the claim and seal
type SuccinctReceipt struct {
	Claim MaybePrunedClaim `json:"claim"`
	Seal  []uint32         `json:"seal"`
}

// FakeReceipt for testing (no seal)
type FakeReceipt struct {
	Claim MaybePrunedClaim `json:"claim"`
}

// MaybePrunedClaim can be Value or Pruned
type MaybePrunedClaim struct {
	Value  *ReceiptClaim `json:"Value,omitempty"`
	Pruned *Digest       `json:"Pruned,omitempty"`
}

// ReceiptClaim contains the full claim data
type ReceiptClaim struct {
	Pre      MaybePrunedSystemState `json:"pre"`
	Post     MaybePrunedSystemState `json:"post"`
	ExitCode ExitCode               `json:"exit_code"`
	Input    MaybePruned            `json:"input"`
	Output   MaybePruned            `json:"output"`
}

// MaybePrunedSystemState for pre/post states
type MaybePrunedSystemState struct {
	Value  *SystemState `json:"Value,omitempty"`
	Pruned *Digest      `json:"Pruned,omitempty"`
}

// SystemState contains PC and merkle root
type SystemState struct {
	PC         uint32   `json:"pc"`
	MerkleRoot []uint32 `json:"merkle_root"` // 8 u32 words (32 bytes)
}

// MaybePruned for input/output
type MaybePruned struct {
	Value  *OutputValue `json:"Value,omitempty"`
	Pruned []uint32     `json:"Pruned,omitempty"` // 8 u32 words
}

// OutputValue contains journal and assumptions
type OutputValue struct {
	Journal     Digest      `json:"journal"`
	Assumptions Assumptions `json:"assumptions"`
}

// Assumptions can be pruned or a list
type Assumptions struct {
	Pruned *Digest  `json:"Pruned,omitempty"`
	Value  []Digest `json:"Value,omitempty"`
}

// ExitCode represents the zkVM exit status
type ExitCode struct {
	Halted      *uint32 `json:"Halted,omitempty"`
	Paused      *uint32 `json:"Paused,omitempty"`
	SystemSplit bool    `json:"SystemSplit,omitempty"`
}

// Digest represents a 32-byte hash (8 u32 words or 32 u8 bytes)
type Digest struct {
	Words []uint32 `json:"words,omitempty"`
	Bytes []uint8  `json:"bytes,omitempty"`
}

// Journal contains the committed journal bytes
type Journal struct {
	Bytes []uint8 `json:"bytes"`
}

// ═══════════════════════════════════════════════════════════════════════════
// Extracted Receipt Data
// ═══════════════════════════════════════════════════════════════════════════

// ReceiptData contains extracted values needed for claim digest computation
type ReceiptData struct {
	// Pre-execution state
	PrePC         uint32
	PreMerkleRoot [32]byte

	// Post-execution state
	PostPC         uint32
	PostMerkleRoot [32]byte

	// Exit codes
	SysExit  uint32 // 0 for Halted, 1 for Paused, 2 for SystemSplit
	UserExit uint32 // Exit code value

	// Digests
	JournalDigest     [32]byte // SHA-256 of journal bytes
	AssumptionsDigest [32]byte // Usually zeros
	InputDigest       [32]byte // Usually zeros
}

// ═══════════════════════════════════════════════════════════════════════════
// Receipt Parsing
// ═══════════════════════════════════════════════════════════════════════════

// ParseReceiptFile reads and parses a RISC Zero receipt JSON file
func ParseReceiptFile(filepath string) (*ReceiptData, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to read receipt file: %w", err)
	}

	var receipt Receipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		return nil, fmt.Errorf("failed to parse receipt JSON: %w", err)
	}

	return ExtractReceiptData(&receipt)
}

// ExtractReceiptData extracts necessary data from a parsed receipt
func ExtractReceiptData(receipt *Receipt) (*ReceiptData, error) {
	data := &ReceiptData{
		InputDigest:       [32]byte{}, // Default to zeros
		AssumptionsDigest: [32]byte{}, // Default to zeros
	}

	// Extract claim based on receipt type
	var claim *ReceiptClaim
	if receipt.Inner.Succinct != nil {
		if receipt.Inner.Succinct.Claim.Value != nil {
			claim = receipt.Inner.Succinct.Claim.Value
		} else {
			return nil, fmt.Errorf("succinct receipt claim is pruned")
		}
	} else if receipt.Inner.Fake != nil {
		if receipt.Inner.Fake.Claim.Value != nil {
			claim = receipt.Inner.Fake.Claim.Value
		} else {
			return nil, fmt.Errorf("fake receipt claim is pruned")
		}
	} else {
		return nil, fmt.Errorf("unsupported receipt type")
	}

	// Extract pre-state
	if claim.Pre.Value != nil {
		data.PrePC = claim.Pre.Value.PC
		data.PreMerkleRoot = u32ArrayToBytes(claim.Pre.Value.MerkleRoot)
	} else {
		return nil, fmt.Errorf("pre-state is pruned")
	}

	// Extract post-state
	if claim.Post.Value != nil {
		data.PostPC = claim.Post.Value.PC
		data.PostMerkleRoot = u32ArrayToBytes(claim.Post.Value.MerkleRoot)
	} else {
		return nil, fmt.Errorf("post-state is pruned")
	}

	// Extract exit codes
	if claim.ExitCode.Halted != nil {
		data.SysExit = 0 // Halted
		data.UserExit = *claim.ExitCode.Halted
	} else if claim.ExitCode.Paused != nil {
		data.SysExit = 1 // Paused
		data.UserExit = *claim.ExitCode.Paused
	} else if claim.ExitCode.SystemSplit {
		data.SysExit = 2 // SystemSplit
		data.UserExit = 0
	} else {
		return nil, fmt.Errorf("unknown exit code format")
	}

	// Compute journal digest from journal bytes
	data.JournalDigest = computeSHA256(receipt.Journal.Bytes)

	// Extract input digest
	if claim.Input.Pruned != nil && len(claim.Input.Pruned) > 0 {
		data.InputDigest = u32ArrayToBytes(claim.Input.Pruned)
	}

	// Extract assumptions digest
	if claim.Output.Value != nil {
		if claim.Output.Value.Assumptions.Pruned != nil {
			data.AssumptionsDigest = digestToBytes(claim.Output.Value.Assumptions.Pruned)
		}
	}

	return data, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Journal Parsing
// ═══════════════════════════════════════════════════════════════════════════

// PublicJournal represents the decoded journal from RISC Zero
type PublicJournal struct {
	InCoin    []uint64 `json:"in_coin"`
	InEnergy  []uint64 `json:"in_energy"`
	OutCoin   []uint64 `json:"out_coin"`
	OutEnergy []uint64 `json:"out_energy"`
}

// ParseJournalFile reads and decodes a journal JSON file
func ParseJournalFile(filepath string) (*PublicJournal, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to read journal file: %w", err)
	}

	var journal PublicJournal
	if err := json.Unmarshal(data, &journal); err != nil {
		return nil, fmt.Errorf("failed to parse journal JSON: %w", err)
	}

	return &journal, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Utility Functions
// ═══════════════════════════════════════════════════════════════════════════

// u32ArrayToBytes converts an array of u32 to 32 bytes (little-endian)
func u32ArrayToBytes(words []uint32) [32]byte {
	var result [32]byte

	if len(words) != 8 {
		return result // Return zeros if not 8 words
	}

	// Convert u32 words to bytes (little-endian)
	for i := 0; i < 8; i++ {
		word := words[i]
		result[i*4] = byte(word)
		result[i*4+1] = byte(word >> 8)
		result[i*4+2] = byte(word >> 16)
		result[i*4+3] = byte(word >> 24)
	}

	return result
}

// digestToBytes converts a Digest to 32 bytes
func digestToBytes(digest *Digest) [32]byte {
	var result [32]byte

	if digest == nil {
		return result
	}

	if len(digest.Bytes) == 32 {
		copy(result[:], digest.Bytes)
	} else if len(digest.Words) == 8 {
		result = u32ArrayToBytes(digest.Words)
	}

	return result
}

// computeSHA256 computes SHA-256 hash of input bytes
func computeSHA256(data []byte) [32]byte {
	return sha256.Sum256(data)
}

// BytesToHex converts bytes to hex string
func BytesToHex(b []byte) string {
	return hex.EncodeToString(b)
}

// GetDefaultReceiptData returns typical default values for testing
func GetDefaultReceiptData() *ReceiptData {
	// Default pre-merkle root from typical RISC Zero execution
	preMerkleRoot, _ := hex.DecodeString("5b29320148ffdc023dfd8139b0daa1369c1abc2684e6e02f448ed329d75e0835")

	var preMerkleRootArray [32]byte
	copy(preMerkleRootArray[:], preMerkleRoot)

	return &ReceiptData{
		PrePC:             0,
		PreMerkleRoot:     preMerkleRootArray,
		PostPC:            0,
		PostMerkleRoot:    [32]byte{}, // Zeros
		SysExit:           0,          // Halted
		UserExit:          0,          // Success
		JournalDigest:     [32]byte{}, // Will be computed
		AssumptionsDigest: [32]byte{}, // Zeros
		InputDigest:       [32]byte{}, // Zeros
	}
}
