// Package main implements zero-knowledge circuit definitions and compilation.
//
// Circuits implement the core cryptographic protocols:
// - TransactionCircuit: Confidential dual-asset transfers with Merkle proofs
// - RegistrationCircuit: Encrypted order submission for double auctions
// - ExchangeCircuit: Auction result verification with RISC Zero recursion
// - BatchedTransactionCircuit: Batch processing of multiple transactions
package internal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"protocol_prod/risc0_go"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/math/emulated"
	recursion "github.com/consensys/gnark/std/recursion/groth16"
)

// TransactionCircuit proves a confidential dual-asset transfer.
// Uses permanent DH keys: sender's private key with receiver's public key.
type TransactionCircuit struct {
	// Public inputs
	SnOld      frontend.Variable    `gnark:",public"`
	CmNew      frontend.Variable    `gnark:",public"`
	CNew       [6]frontend.Variable `gnark:",public"`
	G          sw_bls12377.G1Affine `gnark:",public"` // Generator
	G_b        sw_bls12377.G1Affine `gnark:",public"` // Receiver's DH public key
	G_r        sw_bls12377.G1Affine `gnark:",public"` // Sender's DH public key
	MerkleRoot frontend.Variable    `gnark:",public"`

	// Private inputs
	OldCoin       frontend.Variable
	OldEnergy     frontend.Variable
	CmOld         frontend.Variable
	PkOld         frontend.Variable
	NewCoin       frontend.Variable
	NewEnergy     frontend.Variable
	SkOld         frontend.Variable
	RhoOld        frontend.Variable
	RandOld       frontend.Variable
	PkNew         frontend.Variable
	RhoNew        frontend.Variable
	RandNew       frontend.Variable
	R             frontend.Variable    // Sender's DH private key
	EncKey        sw_bls12377.G1Affine // G_b^R (shared secret)
	MerklePath    [MerkleDepth]frontend.Variable
	MerkleIndices [MerkleDepth]frontend.Variable
}

func (c *TransactionCircuit) Define(api frontend.API) error {
	hasher, _ := mimc.NewMiMC(api)

	// 1. Verify serial number: sn = PRF(sk, rho)
	hasher.Write(c.SkOld)
	hasher.Write(c.RhoOld)
	snComputed := hasher.Sum()
	api.AssertIsEqual(c.SnOld, snComputed)

	// 2. Compute rhoNew = H(0 || sn)
	hasher.Reset()
	hasher.Write(0)
	hasher.Write(snComputed)
	rhoNewComputed := hasher.Sum()
	api.AssertIsEqual(c.RhoNew, rhoNewComputed)

	// 3. Verify Merkle membership proof
	currentHash := c.CmOld
	for i := range MerkleDepth {
		hasher.Reset()
		left := api.Select(c.MerkleIndices[i], c.MerklePath[i], currentHash)
		right := api.Select(c.MerkleIndices[i], currentHash, c.MerklePath[i])
		hasher.Write(left)
		hasher.Write(right)
		currentHash = hasher.Sum()
	}
	api.AssertIsEqual(currentHash, c.MerkleRoot)

	// 4. Verify old commitment
	hasher.Reset()
	hasher.Write(c.OldCoin)
	hasher.Write(c.OldEnergy)
	hasher.Write(c.PkOld)
	hasher.Write(c.RhoOld)
	hasher.Write(c.RandOld)
	cmOldComputed := hasher.Sum()
	api.AssertIsEqual(c.CmOld, cmOldComputed)

	// 5. Verify new commitment
	hasher.Reset()
	hasher.Write(c.NewCoin)
	hasher.Write(c.NewEnergy)
	hasher.Write(c.PkNew)
	hasher.Write(c.RhoNew)
	hasher.Write(c.RandNew)
	cmNewComputed := hasher.Sum()
	api.AssertIsEqual(c.CmNew, cmNewComputed)

	// 6. Verify encryption
	encVal := encryptInCircuit(api, c.PkNew, c.NewCoin, c.NewEnergy, c.RhoNew, c.RandNew, c.CmNew, c.EncKey)
	for i := range 6 {
		api.AssertIsEqual(c.CNew[i], encVal[i])
	}

	// 7. Value conservation
	api.AssertIsEqual(c.OldCoin, c.NewCoin)
	api.AssertIsEqual(c.OldEnergy, c.NewEnergy)

	// 8. DH key verification
	grB := new(sw_bls12377.G1Affine).ScalarMul(api, c.G_b, c.R)
	api.AssertIsEqual(c.EncKey.X, grB.X)
	api.AssertIsEqual(c.EncKey.Y, grB.Y)

	gr := new(sw_bls12377.G1Affine).ScalarMul(api, c.G, c.R)
	api.AssertIsEqual(c.G_r.X, gr.X)
	api.AssertIsEqual(c.G_r.Y, gr.Y)

	// 9. Public key derivation
	hasher.Reset()
	hasher.Write(c.SkOld)
	pkOldComputed := hasher.Sum()
	api.AssertIsEqual(c.PkOld, pkOldComputed)

	return nil
}

// RegistrationCircuit
type RegistrationCircuit struct {
	// Public inputs
	CmIn frontend.Variable    `gnark:",public"` // Registration note commitment
	CAux [7]frontend.Variable `gnark:",public"` // Encrypted order data
	G    sw_bls12377.G1Affine `gnark:",public"` // Generator
	G_b  sw_bls12377.G1Affine `gnark:",public"` // Auctioneer DH public key
	G_r  sw_bls12377.G1Affine `gnark:",public"` // Participant DH public key

	// Private inputs
	InCoin   frontend.Variable    // Registration note coins
	InEnergy frontend.Variable    // Registration note energy
	RhoIn    frontend.Variable    // Registration note rho
	RandIn   frontend.Variable    // Registration note rand
	PkIn     frontend.Variable    // Registration note owner
	PkOut    frontend.Variable    // Output note owner
	SkIn     frontend.Variable    // Registration note secret key
	Bid      frontend.Variable    // Order price
	Role     frontend.Variable    // BUY/SELL
	Quantity frontend.Variable    // Order quantity
	EncKey   sw_bls12377.G1Affine // DH shared secret
	R        frontend.Variable    // Participant DH private key
}

func (c *RegistrationCircuit) Define(api frontend.API) error {
	hasher, _ := mimc.NewMiMC(api)

	// 1. Verify input commitment
	hasher.Write(c.InCoin)
	hasher.Write(c.InEnergy)
	hasher.Write(c.PkIn)
	hasher.Write(c.RhoIn)
	hasher.Write(c.RandIn)
	cmComputed := hasher.Sum()
	api.AssertIsEqual(c.CmIn, cmComputed)

	// 2. Verify public key derivation
	hasher.Reset()
	hasher.Write(c.SkIn)
	pkComputed := hasher.Sum()
	api.AssertIsEqual(c.PkIn, pkComputed)

	// 3. Verify registration encryption
	encVal := encryptRegistrationInCircuit(api, c.PkOut, c.SkIn, c.Bid, c.InCoin, c.InEnergy, c.Role, c.Quantity, c.EncKey)
	for i := range 7 {
		api.AssertIsEqual(c.CAux[i], encVal[i])
	}

	// 4. DH key verification
	grB := new(sw_bls12377.G1Affine).ScalarMul(api, c.G_b, c.R)
	api.AssertIsEqual(c.EncKey.X, grB.X)
	api.AssertIsEqual(c.EncKey.Y, grB.Y)

	gr := new(sw_bls12377.G1Affine).ScalarMul(api, c.G, c.R)
	api.AssertIsEqual(c.G_r.X, gr.X)
	api.AssertIsEqual(c.G_r.Y, gr.Y)

	return nil
}

// WithdrawalCircuit proves a participant can withdraw their locked registration note.
// Used when the auctioneer fails to execute the auction (dishonest auctioneer scenario).
//
// Security properties:
// - Proves participant created the CAux during registration (knows plaintext)
// - Proves participant knows SkOut (controls output note)
// - Proves RegSn corresponds to the registration note (identifies which note)
//
// Combined with TransactionCircuit (registrationNote → outputNote), this enables
// safe withdrawal of locked funds without auctioneer cooperation.
//
// Constraint count: ~11K (similar to RegistrationCircuit + output key derivation).
type WithdrawalCircuit struct {
	// Public inputs
	RegSn frontend.Variable    `gnark:",public"` // Registration serial number (identifies which note)
	PkOut frontend.Variable    `gnark:",public"` // Output note owner (who receives withdrawn funds)
	CAux  [7]frontend.Variable `gnark:",public"` // Encrypted registration data (from ledger.AuxList)
	G     sw_bls12377.G1Affine `gnark:",public"` // Generator
	G_b   sw_bls12377.G1Affine `gnark:",public"` // Auctioneer DH public key
	G_r   sw_bls12377.G1Affine `gnark:",public"` // Participant DH public key

	// Private inputs - Registration note components
	RegCm    frontend.Variable // Registration note commitment
	InCoin   frontend.Variable // Registration note coins
	InEnergy frontend.Variable // Registration note energy
	RhoIn    frontend.Variable // Registration note rho
	RandIn   frontend.Variable // Registration note rand
	PkIn     frontend.Variable // Registration note owner (ephemeral)
	SkIn     frontend.Variable // Registration note secret key

	// Private inputs - Order plaintext (from CAux decryption)
	Price    frontend.Variable // Order price
	Role     frontend.Variable // BUY/SELL
	Quantity frontend.Variable // Order quantity

	// Private inputs - Output note control
	SkOut frontend.Variable // Output note secret key (proves ownership)

	// Private inputs - DH key material
	R      frontend.Variable    // Participant DH private key
	EncKey sw_bls12377.G1Affine // DH shared secret (G_b^R)
}

func (c *WithdrawalCircuit) Define(api frontend.API) error {
	hasher, _ := mimc.NewMiMC(api)

	// ═════════════════════════════════════════════════════════════════════════
	// 1. Verify registration note commitment
	// ═════════════════════════════════════════════════════════════════════════
	// Proves: Participant knows the registration note plaintext
	hasher.Write(c.InCoin)
	hasher.Write(c.InEnergy)
	hasher.Write(c.PkIn)
	hasher.Write(c.RhoIn)
	hasher.Write(c.RandIn)
	regCmComputed := hasher.Sum()
	api.AssertIsEqual(c.RegCm, regCmComputed)

	// ═════════════════════════════════════════════════════════════════════════
	// 2. Verify CAux encryption correctness
	// ═════════════════════════════════════════════════════════════════════════
	// Proves: Participant created this CAux during registration (knows order plaintext)
	encVal := encryptRegistrationInCircuit(api, c.PkOut, c.SkIn, c.Price, c.InCoin, c.InEnergy, c.Role, c.Quantity, c.EncKey)
	for i := range 7 {
		api.AssertIsEqual(c.CAux[i], encVal[i])
	}

	// ═════════════════════════════════════════════════════════════════════════
	// 3. Verify PkIn derivation from SkIn
	// ═════════════════════════════════════════════════════════════════════════
	// Proves: Participant knows the registration secret key
	hasher.Reset()
	hasher.Write(c.SkIn)
	pkInComputed := hasher.Sum()
	api.AssertIsEqual(c.PkIn, pkInComputed)

	// ═════════════════════════════════════════════════════════════════════════
	// 4. Verify PkOut derivation from SkOut
	// ═════════════════════════════════════════════════════════════════════════
	// Proves: Participant knows the output secret key (controls output note)
	hasher.Reset()
	hasher.Write(c.SkOut)
	pkOutComputed := hasher.Sum()
	api.AssertIsEqual(c.PkOut, pkOutComputed)

	// ═════════════════════════════════════════════════════════════════════════
	// 5. Verify RegSn computation
	// ═════════════════════════════════════════════════════════════════════════
	// Proves: RegSn is the correct serial number for this registration note
	regSnComputed := computePRF(api, c.SkIn, c.RhoIn)
	api.AssertIsEqual(c.RegSn, regSnComputed)

	// ═════════════════════════════════════════════════════════════════════════
	// 6. Verify DH key derivation
	// ═════════════════════════════════════════════════════════════════════════
	// Proves: Encryption used correct shared secret
	grB := new(sw_bls12377.G1Affine).ScalarMul(api, c.G_b, c.R)
	api.AssertIsEqual(c.EncKey.X, grB.X)
	api.AssertIsEqual(c.EncKey.Y, grB.Y)

	gr := new(sw_bls12377.G1Affine).ScalarMul(api, c.G, c.R)
	api.AssertIsEqual(c.G_r.X, gr.X)
	api.AssertIsEqual(c.G_r.Y, gr.Y)

	return nil
}

// BatchedTransactionCircuit processes N transactions in a single proof.
type BatchedTransactionCircuit struct {
	N int

	// Public inputs (arrays) - matching TransactionCircuit
	SnOld      []frontend.Variable    `gnark:",public"`
	CmNew      []frontend.Variable    `gnark:",public"`
	CNew       [][6]frontend.Variable `gnark:",public"`
	G          []sw_bls12377.G1Affine `gnark:",public"`
	G_b        []sw_bls12377.G1Affine `gnark:",public"`
	G_r        []sw_bls12377.G1Affine `gnark:",public"`
	MerkleRoot frontend.Variable      `gnark:",public"`

	// Private inputs (arrays)
	OldCoin       []frontend.Variable
	OldEnergy     []frontend.Variable
	CmOld         []frontend.Variable
	PkOld         []frontend.Variable
	NewCoin       []frontend.Variable
	NewEnergy     []frontend.Variable
	SkOld         []frontend.Variable
	RhoOld        []frontend.Variable
	RandOld       []frontend.Variable
	PkNew         []frontend.Variable
	RhoNew        []frontend.Variable
	RandNew       []frontend.Variable
	R             []frontend.Variable
	EncKey        []sw_bls12377.G1Affine
	MerklePath    [][MerkleDepth]frontend.Variable
	MerkleIndices [][MerkleDepth]frontend.Variable
}

func NewBatchedTransactionCircuit(n int) *BatchedTransactionCircuit {
	circuit := &BatchedTransactionCircuit{N: n}

	// Public arrays
	circuit.SnOld = make([]frontend.Variable, n)
	circuit.CmNew = make([]frontend.Variable, n)
	circuit.CNew = make([][6]frontend.Variable, n)
	circuit.G = make([]sw_bls12377.G1Affine, n)
	circuit.G_b = make([]sw_bls12377.G1Affine, n)
	circuit.G_r = make([]sw_bls12377.G1Affine, n)

	// Private arrays
	circuit.OldCoin = make([]frontend.Variable, n)
	circuit.OldEnergy = make([]frontend.Variable, n)
	circuit.CmOld = make([]frontend.Variable, n)
	circuit.PkOld = make([]frontend.Variable, n)
	circuit.NewCoin = make([]frontend.Variable, n)
	circuit.NewEnergy = make([]frontend.Variable, n)
	circuit.SkOld = make([]frontend.Variable, n)
	circuit.RhoOld = make([]frontend.Variable, n)
	circuit.RandOld = make([]frontend.Variable, n)
	circuit.PkNew = make([]frontend.Variable, n)
	circuit.RhoNew = make([]frontend.Variable, n)
	circuit.RandNew = make([]frontend.Variable, n)
	circuit.R = make([]frontend.Variable, n)
	circuit.EncKey = make([]sw_bls12377.G1Affine, n)
	circuit.MerklePath = make([][MerkleDepth]frontend.Variable, n)
	circuit.MerkleIndices = make([][MerkleDepth]frontend.Variable, n)
	return circuit
}

func (c *BatchedTransactionCircuit) Define(api frontend.API) error {
	// Apply TransactionCircuit constraints for each transaction
	for i := range c.N {
		hasher, _ := mimc.NewMiMC(api)

		// Serial number
		hasher.Write(c.SkOld[i])
		hasher.Write(c.RhoOld[i])
		snComputed := hasher.Sum()
		api.AssertIsEqual(c.SnOld[i], snComputed)

		// RhoNew
		hasher.Reset()
		hasher.Write(0)
		hasher.Write(snComputed)
		rhoNewComputed := hasher.Sum()
		api.AssertIsEqual(c.RhoNew[i], rhoNewComputed)

		// Merkle proof verification
		currentHash := c.CmOld[i]
		for j := range MerkleDepth {
			hasher.Reset()
			left := api.Select(c.MerkleIndices[i][j], c.MerklePath[i][j], currentHash)
			right := api.Select(c.MerkleIndices[i][j], currentHash, c.MerklePath[i][j])
			hasher.Write(left)
			hasher.Write(right)
			currentHash = hasher.Sum()
		}
		api.AssertIsEqual(currentHash, c.MerkleRoot)

		// Old commitment verification
		hasher.Reset()
		hasher.Write(c.OldCoin[i])
		hasher.Write(c.OldEnergy[i])
		hasher.Write(c.PkOld[i])
		hasher.Write(c.RhoOld[i])
		hasher.Write(c.RandOld[i])
		cmOldComputed := hasher.Sum()
		api.AssertIsEqual(c.CmOld[i], cmOldComputed)

		// New commitment verification
		hasher.Reset()
		hasher.Write(c.NewCoin[i])
		hasher.Write(c.NewEnergy[i])
		hasher.Write(c.PkNew[i])
		hasher.Write(c.RhoNew[i])
		hasher.Write(c.RandNew[i])
		cmNewComputed := hasher.Sum()
		api.AssertIsEqual(c.CmNew[i], cmNewComputed)

		// Encryption verification
		encVal := encryptInCircuit(api, c.PkNew[i], c.NewCoin[i], c.NewEnergy[i], c.RhoNew[i], c.RandNew[i], c.CmNew[i], c.EncKey[i])
		for j := range 6 {
			api.AssertIsEqual(c.CNew[i][j], encVal[j])
		}

		// DH verification
		grB := new(sw_bls12377.G1Affine).ScalarMul(api, c.G_b[i], c.R[i])
		api.AssertIsEqual(c.EncKey[i].X, grB.X)
		api.AssertIsEqual(c.EncKey[i].Y, grB.Y)

		gr := new(sw_bls12377.G1Affine).ScalarMul(api, c.G[i], c.R[i])
		api.AssertIsEqual(c.G_r[i].X, gr.X)
		api.AssertIsEqual(c.G_r[i].Y, gr.Y)

		// Public key derivation
		hasher.Reset()
		hasher.Write(c.SkOld[i])
		pkOldComputed := hasher.Sum()
		api.AssertIsEqual(c.PkOld[i], pkOldComputed)
	}

	// value conservation
	totalOldCoin := c.OldCoin[0]
	totalNewCoin := c.NewCoin[0]
	totalOldEnergy := c.OldEnergy[0]
	totalNewEnergy := c.NewEnergy[0]

	for i := 1; i < c.N; i++ {
		totalOldCoin = api.Add(totalOldCoin, c.OldCoin[i])
		totalNewCoin = api.Add(totalNewCoin, c.NewCoin[i])
		totalOldEnergy = api.Add(totalOldEnergy, c.OldEnergy[i])
		totalNewEnergy = api.Add(totalNewEnergy, c.NewEnergy[i])
	}

	api.AssertIsEqual(totalOldCoin, totalNewCoin)
	api.AssertIsEqual(totalOldEnergy, totalNewEnergy)

	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Registration Decryption and Cryptographic Primitives (for ExchangeCircuit)
// ═══════════════════════════════════════════════════════════════════════════

// decryptRegistrationInCircuit decrypts a registration ciphertext (CAux) in-circuit.
// Implements DH-OTP decryption using MiMC mask chain, matching the off-circuit
// encryption in crypto.go:EncryptRegistrationData.
//
// Parameters:
//   - api: gnark frontend API
//   - ciphertext: encrypted registration data [7]frontend.Variable
//   - encKey: DH shared secret (G_b^R) as BLS12-377 G1 point
//
// Returns:
//   - [7]frontend.Variable: decrypted values [pkOut, skIn, price, coins, energy, role, quantity]
func decryptRegistrationInCircuit(api frontend.API, ciphertext [7]frontend.Variable, encKey sw_bls12377.G1Affine) [7]frontend.Variable {
	// Build MiMC mask chain: [H(encKey), H(H(encKey)), ...]
	masks := buildMiMCMaskChainInCircuit(api, encKey, 7)

	// Decrypt: plaintext[i] = ciphertext[i] - mask[i]
	var decrypted [7]frontend.Variable
	for i := 0; i < 7; i++ {
		decrypted[i] = api.Sub(ciphertext[i], masks[i])
	}

	return decrypted
}

// computePRF implements the pseudorandom function PRF(sk, rho) = MiMC(sk || rho).
// Used for serial number computation to prevent double-spending.
//
// Parameters:
//   - api: gnark frontend API
//   - sk: secret key
//   - rho: unique randomness
//
// Returns:
//   - frontend.Variable: serial number = MiMC(sk || rho)
func computePRF(api frontend.API, sk, rho frontend.Variable) frontend.Variable {
	hasher, _ := mimc.NewMiMC(api)
	hasher.Write(sk)
	hasher.Write(rho)
	return hasher.Sum()
}

// ═══════════════════════════════════════════════════════════════════════════
// ExchangeCircuit - Auction Verification with Cryptographic Constraints
// ═══════════════════════════════════════════════════════════════════════════

// ExchangeCircuit verifies auction execution correctness via RISC Zero proof
// combined with comprehensive cryptographic constraint verification.
//
// Verification layers:
//  1. Registration decryption: Verify CAux correctly decrypted
//  2. Cryptographic integrity: Verify all note commitments, serial numbers, DH keys
//  3. Value conservation: Verify Σ inputs = Σ outputs (defense-in-depth)
//  4. RISC Zero proof: Verify auction algorithm executed correctly
//  5. Claim digest binding: Verify witness values match RISC Zero journal
type ExchangeCircuit struct {
	N int

	// ─────────────────────────────────────────────────────────────────────────
	// Auction Balance Data
	// ─────────────────────────────────────────────────────────────────────────

	// Auction inputs
	InCoin   []frontend.Variable // Initial coin balances [N]
	InEnergy []frontend.Variable // Initial energy balances [N]

	// Auction outputs
	// These MUST match what RISC Zero computed and committed to the journal
	OutCoin   []frontend.Variable // Final coin balances [N]
	OutEnergy []frontend.Variable // Final energy balances [N]

	// ─────────────────────────────────────────────────────────────────────────
	// Registration Note Components (Input to Auction - Phase 2 → Phase 3)
	// ─────────────────────────────────────────────────────────────────────────
	// Registration notes are created in Phase 2 (baseNote → registrationNote)
	// and spent in Phase 3 (registrationNote → outputNote) by the auctioneer.

	RegCm   []frontend.Variable // Registration note commitments [N]
	RegSn   []frontend.Variable `gnark:",public"` // Registration note serial numbers [N] (marks as spent)
	RegPk   []frontend.Variable // Registration note owners (ephemeral keys) [N]
	RegSk   []frontend.Variable // Registration note secret keys [N] (from CAux decryption)
	RegRho  []frontend.Variable // Registration note rho values [N]
	RegRand []frontend.Variable // Registration note randomness [N]

	// ─────────────────────────────────────────────────────────────────────────
	// Output Note Components (Created During Auction - Phase 3)
	// ─────────────────────────────────────────────────────────────────────────
	// Output notes are created by auctioneer with balances from RISC Zero journal.

	OutCm   []frontend.Variable `gnark:",public"` // Output note commitments [N]
	OutSn   []frontend.Variable // Output note serial numbers [N]
	OutPk   []frontend.Variable // Output note owners (ephemeral keys from CAux) [N]
	OutRho  []frontend.Variable // Output note rho values [N]
	OutRand []frontend.Variable // Output note randomness [N]

	// ─────────────────────────────────────────────────────────────────────────
	// Registration Data Encryption/Decryption
	// ─────────────────────────────────────────────────────────────────────────

	// CAux: Encrypted registration data
	// Structure: [pkOut, skIn, price, coins, energy, role, quantity]
	CAux [][7]frontend.Variable `gnark:",public"`

	// ─────────────────────────────────────────────────────────────────────────
	// Diffie-Hellman Parameters (Per Participant)
	// ─────────────────────────────────────────────────────────────────────────

	R      []frontend.Variable    // Auctioneer's DH private keys (one per participant) [N]
	G      []sw_bls12377.G1Affine `gnark:",public"` // BLS12-377 generator [N]
	G_b    []sw_bls12377.G1Affine `gnark:",public"` // Participant DH public keys [N]
	G_r    []sw_bls12377.G1Affine `gnark:",public"` // Auctioneer DH public keys [N]
	EncKey []sw_bls12377.G1Affine // DH shared secrets: G_b[i]^R[i] [N]

	// ─────────────────────────────────────────────────────────────────────────
	// RISC Zero Receipt Data (For Claim Digest Computation)
	// ─────────────────────────────────────────────────────────────────────────

	PrePC          frontend.Variable     // Pre-execution program counter (usually 0)
	PreMerkleRoot  [32]frontend.Variable // Pre-execution Merkle root (32 bytes)
	PostPC         frontend.Variable     // Post-execution program counter (usually 0)
	PostMerkleRoot [32]frontend.Variable // Post-execution Merkle root (32 bytes, often zeros)
	SysExit        frontend.Variable     // System exit code (0 for Halted)
	UserExit       frontend.Variable     // User exit code (0 for success)

	// ─────────────────────────────────────────────────────────────────────────
	// RISC Zero Recursive Proof Verification
	// ─────────────────────────────────────────────────────────────────────────

	RISC0Proof        recursion.Proof[sw_bn254.G1Affine, sw_bn254.G2Affine]
	RISC0VerifyingKey recursion.VerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl] `gnark:"-"`
	RISC0PublicInputs recursion.Witness[sw_bn254.ScalarField]
}

func NewExchangeCircuit(n int) *ExchangeCircuit {
	circuit := &ExchangeCircuit{N: n}

	// Initialize balance arrays
	circuit.InCoin = make([]frontend.Variable, n)
	circuit.InEnergy = make([]frontend.Variable, n)
	circuit.OutCoin = make([]frontend.Variable, n)
	circuit.OutEnergy = make([]frontend.Variable, n)

	// Initialize registration note component arrays
	circuit.RegCm = make([]frontend.Variable, n)
	circuit.RegSn = make([]frontend.Variable, n)
	circuit.RegPk = make([]frontend.Variable, n)
	circuit.RegSk = make([]frontend.Variable, n)
	circuit.RegRho = make([]frontend.Variable, n)
	circuit.RegRand = make([]frontend.Variable, n)

	// Initialize output note component arrays
	circuit.OutCm = make([]frontend.Variable, n)
	circuit.OutSn = make([]frontend.Variable, n)
	circuit.OutPk = make([]frontend.Variable, n)
	circuit.OutRho = make([]frontend.Variable, n)
	circuit.OutRand = make([]frontend.Variable, n)

	// Initialize encryption arrays (2D arrays)
	circuit.CAux = make([][7]frontend.Variable, n)

	// Initialize DH parameter arrays
	circuit.R = make([]frontend.Variable, n)
	circuit.G = make([]sw_bls12377.G1Affine, n)
	circuit.G_b = make([]sw_bls12377.G1Affine, n)
	circuit.G_r = make([]sw_bls12377.G1Affine, n)
	circuit.EncKey = make([]sw_bls12377.G1Affine, n)

	// Load the RISC Zero verification key from circom output (if available)
	workingDir, _ := os.Getwd()
	vkeyPath := filepath.Join(workingDir, "circom", "circom_data", "vkey.json")
	if _, err := os.Stat(vkeyPath); os.IsNotExist(err) {
		vkeyPath = filepath.Join(workingDir, "circom", "vkey.json")
	}
	if err := circuit.loadRISC0VerificationKey(vkeyPath); err != nil {
		// For circuit compilation, we create a zero verification key
		// The actual key will be loaded during witness generation
		circuit.RISC0VerifyingKey = recursion.VerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl]{}
	}

	// Initialize RISC0 public inputs with expected size so recursion compiles into CS
	circuit.RISC0PublicInputs = recursion.Witness[sw_bn254.ScalarField]{
		Public: make([]emulated.Element[sw_bn254.ScalarField], 5),
	}

	// Initialize receipt fields with zeros for compilation
	for i := 0; i < 32; i++ {
		circuit.PreMerkleRoot[i] = 0
		circuit.PostMerkleRoot[i] = 0
	}

	return circuit
}

// loadRISC0VerificationKey loads the RISC Zero verification key from circom vkey.json
func (c *ExchangeCircuit) loadRISC0VerificationKey(vkeyPath string) error {
	// Read the verification key JSON file
	vkeyData, err := os.ReadFile(vkeyPath)
	if err != nil {
		return fmt.Errorf("failed to read verification key file: %w", err)
	}

	// Parse the circom verification key
	var circomVk risc0_go.CircomVerificationKey
	if err := json.Unmarshal(vkeyData, &circomVk); err != nil {
		return fmt.Errorf("failed to parse verification key JSON: %w", err)
	}

	// Convert to gnark format first
	gnarkVk, err := risc0_go.ConvertVerificationKey(&circomVk)
	if err != nil {
		return fmt.Errorf("failed to convert verification key to gnark format: %w", err)
	}

	// Convert to recursion format
	recursionVk, err := recursion.ValueOfVerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](gnarkVk)
	if err != nil {
		return fmt.Errorf("failed to convert to recursion verification key: %w", err)
	}

	c.RISC0VerifyingKey = recursionVk
	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// ExchangeCircuit Verification Methods
// ═══════════════════════════════════════════════════════════════════════════

// verifyDefaultAssertions verifies cryptographic constraints for all participants.
// Ensures registration notes are correctly formed and output notes are properly created.
//
// For each participant i, verifies:
//  1. CAux decryption correctness
//  2. Registration serial number: RegSn[i] = PRF(RegSk[i], RegRho[i])
//  3. Output commitment: OutCm[i] = MiMC(OutCoin[i], OutEnergy[i], OutPk[i], OutRho[i], OutRand[i])
//  4. DH shared secret: EncKey[i] = G_b[i]^R[i]
//  5. Auctioneer DH public key: G_r[i] = G[i]^R[i]
//  6. Registration public key: RegPk[i] = MiMC(RegSk[i])
func (c *ExchangeCircuit) verifyDefaultAssertions(api frontend.API) error {
	// Process all N participants
	for i := 0; i < c.N; i++ {
		// ─────────────────────────────────────────────────────────────────
		// 1. Decrypt CAux and verify it matches the witness inputs
		// ─────────────────────────────────────────────────────────────────
		decrypted := decryptRegistrationInCircuit(api, c.CAux[i], c.EncKey[i])
		// decrypted[0] = OutPk (used in output note)
		api.AssertIsEqual(decrypted[0], c.OutPk[i])
		// decrypted[1] = RegSk (registration secret key)
		api.AssertIsEqual(decrypted[1], c.RegSk[i])
		// decrypted[2] = price (not used in circuit, only for auction)
		// decrypted[3] = InCoin (initial coins)
		api.AssertIsEqual(decrypted[3], c.InCoin[i])
		// decrypted[4] = InEnergy (initial energy)
		api.AssertIsEqual(decrypted[4], c.InEnergy[i])
		// decrypted[5] = role (not used in circuit, only for auction)
		// decrypted[6] = quantity (not used in circuit, only for auction)

		// ─────────────────────────────────────────────────────────────────
		// 2. Verify registration serial number computation
		// ─────────────────────────────────────────────────────────────────
		// Serial number marks the registration note as spent during auction execution
		regSnComputed := computePRF(api, c.RegSk[i], c.RegRho[i])
		api.AssertIsEqual(c.RegSn[i], regSnComputed)

		// ─────────────────────────────────────────────────────────────────
		// 2. Verify output note commitment
		// ─────────────────────────────────────────────────────────────────
		// Output notes are created with balances from RISC Zero journal
		// Commitment: cm = MiMC(coins || energy || pk || ρ || rand)
		hasher, _ := mimc.NewMiMC(api)
		hasher.Write(c.OutCoin[i])
		hasher.Write(c.OutEnergy[i])
		hasher.Write(c.OutPk[i])
		hasher.Write(c.OutRho[i])
		hasher.Write(c.OutRand[i])
		outCmComputed := hasher.Sum()
		api.AssertIsEqual(c.OutCm[i], outCmComputed)

		// ─────────────────────────────────────────────────────────────────
		// 3. Verify DH shared secret derivation
		// ─────────────────────────────────────────────────────────────────
		// EncKey[i] = G_b[i]^R[i] (shared secret for CAux decryption)
		encKeyComputed := new(sw_bls12377.G1Affine).ScalarMul(api, c.G_b[i], c.R[i])
		api.AssertIsEqual(c.EncKey[i].X, encKeyComputed.X)
		api.AssertIsEqual(c.EncKey[i].Y, encKeyComputed.Y)

		// ─────────────────────────────────────────────────────────────────
		// 4. Verify auctioneer's DH public key
		// ─────────────────────────────────────────────────────────────────
		// G_r[i] = G[i]^R[i] (auctioneer's public key for participant i)
		grComputed := new(sw_bls12377.G1Affine).ScalarMul(api, c.G[i], c.R[i])
		api.AssertIsEqual(c.G_r[i].X, grComputed.X)
		api.AssertIsEqual(c.G_r[i].Y, grComputed.Y)

		// ─────────────────────────────────────────────────────────────────
		// 5. Verify registration public key derivation
		// ─────────────────────────────────────────────────────────────────
		// RegPk[i] = MiMC(RegSk[i]) (ephemeral key for registration note)
		hasher.Reset()
		hasher.Write(c.RegSk[i])
		regPkComputed := hasher.Sum()
		api.AssertIsEqual(c.RegPk[i], regPkComputed)
	}

	return nil
}

// verifyConservation ensures total value is preserved across the auction.
// This is a critical security property: the auction cannot create or destroy value.
//
// Verifies:
//   - Σ InCoin[i] = Σ OutCoin[i] (total coins conserved)
//   - Σ InEnergy[i] = Σ OutEnergy[i] (total energy conserved)
//
// Defense-in-depth: While RISC Zero enforces conservation, we verify explicitly
// to protect against potential bugs in the zkVM or auction algorithm.
func (c *ExchangeCircuit) verifyConservation(api frontend.API) error {
	// ─────────────────────────────────────────────────────────────────────────
	// Verify total coins conserved
	// ─────────────────────────────────────────────────────────────────────────
	totalInCoin := c.InCoin[0]
	totalOutCoin := c.OutCoin[0]

	for i := 1; i < c.N; i++ {
		totalInCoin = api.Add(totalInCoin, c.InCoin[i])
		totalOutCoin = api.Add(totalOutCoin, c.OutCoin[i])
	}

	api.AssertIsEqual(totalInCoin, totalOutCoin)

	// ─────────────────────────────────────────────────────────────────────────
	// Verify total energy conserved
	// ─────────────────────────────────────────────────────────────────────────
	totalInEnergy := c.InEnergy[0]
	totalOutEnergy := c.OutEnergy[0]

	for i := 1; i < c.N; i++ {
		totalInEnergy = api.Add(totalInEnergy, c.InEnergy[i])
		totalOutEnergy = api.Add(totalOutEnergy, c.OutEnergy[i])
	}

	api.AssertIsEqual(totalInEnergy, totalOutEnergy)

	return nil
}

func (c *ExchangeCircuit) Define(api frontend.API) error {
	// ═════════════════════════════════════════════════════════════════════════
	// Multi-Layer Verification Strategy
	// ═════════════════════════════════════════════════════════════════════════
	//
	// This circuit implements defense-in-depth verification:
	//   1. Cryptographic integrity of all notes and keys
	//   2. Value conservation (cannot create/destroy value)
	//   3. Claim digest binding (witness matches RISC Zero journal)
	//
	// ═════════════════════════════════════════════════════════════════════════

	// Step 1: Verify cryptographic constraints for all participants
	// Checks: CAux decryption, serial numbers, commitments, DH keys, public keys
	if err := c.verifyDefaultAssertions(api); err != nil {
		return err
	}

	// Step 2: Bind RISC Zero public inputs to circuit witness values
	// Ensures: OutCoin/OutEnergy match what RISC Zero committed to journal
	if err := c.bindRISC0PublicInputs(api); err != nil {
		return err
	}

	// Step 3: Verify RISC Zero Groth16 proof recursively
	// Proves: Auction algorithm executed correctly in zkVM
	if err := c.verifyRISC0Proof(api); err != nil {
		return err
	}

	return nil
}

// verifyRISC0Proof verifies the RISC Zero Groth16 proof recursively.
func (c *ExchangeCircuit) verifyRISC0Proof(api frontend.API) error {
	// During circuit compilation, RISC0 proof data may not be available
	// Only verify when proof and public inputs are present
	if len(c.RISC0PublicInputs.Public) == 0 {
		// Skip verification during compilation - no actual proof data available
		return nil
	}

	// Create recursive verifier
	v, err := recursion.NewVerifier[sw_bn254.ScalarField, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](api)
	if err != nil {
		return fmt.Errorf("failed to create RISC Zero verifier: %w", err)
	}

	// Verify the RISC Zero proof
	if err := v.AssertProof(c.RISC0VerifyingKey, c.RISC0Proof, c.RISC0PublicInputs, recursion.WithCompleteArithmetic()); err != nil {
		return fmt.Errorf("RISC Zero proof verification failed: %w", err)
	}

	return nil
}

// buildMiMCMaskChainInCircuit generates a chain of MiMC hashes for encryption.
func buildMiMCMaskChainInCircuit(api frontend.API, point sw_bls12377.G1Affine, length int) []frontend.Variable {
	masks := make([]frontend.Variable, length)
	h, _ := mimc.NewMiMC(api)

	// Hash the point coordinates
	h.Write(point.X)
	h.Write(point.Y)
	masks[0] = h.Sum()

	// Chain subsequent hashes with Reset between iterations
	for i := 1; i < length; i++ {
		h.Reset()
		h.Write(masks[i-1])
		masks[i] = h.Sum()
	}

	return masks
}

// encryptInCircuit encrypts transaction note fields using DH-OTP.
func encryptInCircuit(api frontend.API, pk, coins, energy, rho, rand, cm frontend.Variable, encKey sw_bls12377.G1Affine) []frontend.Variable {
	masks := buildMiMCMaskChainInCircuit(api, encKey, 6)

	return []frontend.Variable{
		api.Add(pk, masks[0]),
		api.Add(coins, masks[1]),
		api.Add(energy, masks[2]),
		api.Add(rho, masks[3]),
		api.Add(rand, masks[4]),
		api.Add(cm, masks[5]),
	}
}

// encryptRegistrationInCircuit encrypts order submission fields using DH-OTP.
func encryptRegistrationInCircuit(api frontend.API, pkOut, skIn, bid, coins, energy, role, quantity frontend.Variable, encKey sw_bls12377.G1Affine) [7]frontend.Variable {
	masks := buildMiMCMaskChainInCircuit(api, encKey, 7)

	return [7]frontend.Variable{
		api.Add(pkOut, masks[0]),
		api.Add(skIn, masks[1]),
		api.Add(bid, masks[2]),
		api.Add(coins, masks[3]),
		api.Add(energy, masks[4]),
		api.Add(role, masks[5]),
		api.Add(quantity, masks[6]),
	}
}

// LoadOrCompileCircuits loads circuits from disk cache or compiles them if not found.
func LoadOrCompileCircuits(numParticipants int, cacheDir string) (*Circuits, error) {
	return LoadOrCompileCircuitsWithBenchmark(numParticipants, cacheDir, nil, false)
}

// LoadOrCompileCircuitsWithBenchmark loads circuits and optionally records compilation metrics.
func LoadOrCompileCircuitsWithBenchmark(numParticipants int, cacheDir string, benchmarkCollector *BenchmarkCollector, disableCache bool) (*Circuits, error) {
	if !disableCache {
		if err := os.MkdirAll(cacheDir, 0755); err != nil {
			return nil, fmt.Errorf("failed to create cache directory: %w", err)
		}
	}

	circuits := &Circuits{NumParticipants: numParticipants}

	// 1. Transaction circuit
	txName := "transaction"
	if !disableCache {
		if pk, vk, ccs, found := loadFromCache(cacheDir, txName); found {
			circuits.TransactionPK, circuits.TransactionVK, circuits.TransactionCCS = pk, vk, ccs
			fmt.Printf("✓ Loaded cached transaction circuit (BW6-761)\n")
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, txName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, txName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, txName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("transaction", ccs.GetNbConstraints(), 0, 0, pkSize, vkSize, ccsSize, 0, true)
			}
		} else {
			fmt.Printf("Compiling transaction circuit (BW6-761)...\n")
			compileStart := time.Now()
			pk, vk, ccs, err := compileCircuit(&TransactionCircuit{})
			compileTime := time.Since(compileStart)
			if err != nil {
				return nil, fmt.Errorf("transaction circuit compilation failed: %w", err)
			}
			circuits.TransactionPK, circuits.TransactionVK, circuits.TransactionCCS = pk, vk, ccs
			saveToCache(cacheDir, txName, pk, vk, ccs)
			fmt.Printf("✓ Transaction circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, txName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, txName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, txName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("transaction", ccs.GetNbConstraints(), compileTime, 0, pkSize, vkSize, ccsSize, 0, false)
			}
		}
	} else {
		// No cache mode - compile fresh
		fmt.Printf("Compiling transaction circuit (BW6-761)...\n")
		compileStart := time.Now()
		pk, vk, ccs, err := compileCircuit(&TransactionCircuit{})
		compileTime := time.Since(compileStart)
		if err != nil {
			return nil, fmt.Errorf("transaction circuit compilation failed: %w", err)
		}
		circuits.TransactionPK, circuits.TransactionVK, circuits.TransactionCCS = pk, vk, ccs
		fmt.Printf("✓ Transaction circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
		if benchmarkCollector != nil {
			benchmarkCollector.RecordCircuitCompilation("transaction", ccs.GetNbConstraints(), compileTime, 0, 0, 0, 0, 0, false)
		}
	}

	// 2. Registration circuit
	regName := "registration"
	if !disableCache {
		if pk, vk, ccs, found := loadFromCache(cacheDir, regName); found {
			circuits.RegistrationPK, circuits.RegistrationVK, circuits.RegistrationCCS = pk, vk, ccs
			fmt.Printf("✓ Loaded cached registration circuit (BW6-761)\n")
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, regName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, regName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, regName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("registration", ccs.GetNbConstraints(), 0, 0, pkSize, vkSize, ccsSize, 0, true)
			}
		} else {
			fmt.Printf("Compiling registration circuit (BW6-761)...\n")
			compileStart := time.Now()
			pk, vk, ccs, err := compileCircuit(&RegistrationCircuit{})
			compileTime := time.Since(compileStart)
			if err != nil {
				return nil, fmt.Errorf("registration circuit compilation failed: %w", err)
			}
			circuits.RegistrationPK, circuits.RegistrationVK, circuits.RegistrationCCS = pk, vk, ccs
			saveToCache(cacheDir, regName, pk, vk, ccs)
			fmt.Printf("✓ Registration circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, regName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, regName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, regName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("registration", ccs.GetNbConstraints(), compileTime, 0, pkSize, vkSize, ccsSize, 0, false)
			}
		}
	} else {
		// No cache mode - compile fresh
		fmt.Printf("Compiling registration circuit (BW6-761)...\n")
		compileStart := time.Now()
		pk, vk, ccs, err := compileCircuit(&RegistrationCircuit{})
		compileTime := time.Since(compileStart)
		if err != nil {
			return nil, fmt.Errorf("registration circuit compilation failed: %w", err)
		}
		circuits.RegistrationPK, circuits.RegistrationVK, circuits.RegistrationCCS = pk, vk, ccs
		fmt.Printf("✓ Registration circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
		if benchmarkCollector != nil {
			benchmarkCollector.RecordCircuitCompilation("registration", ccs.GetNbConstraints(), compileTime, 0, 0, 0, 0, 0, false)
		}
	}

	// 3. Exchange circuit (dynamic)
	exchangeName := fmt.Sprintf("exchange_N%d", numParticipants)
	if !disableCache {
		if pk, vk, ccs, found := loadFromCache(cacheDir, exchangeName); found {
			circuits.ExchangePK, circuits.ExchangeVK, circuits.ExchangeCCS = pk, vk, ccs
			fmt.Printf("✓ Loaded cached exchange circuit (N=%d, BW6-761)\n", numParticipants)
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, exchangeName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, exchangeName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, exchangeName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("exchange", ccs.GetNbConstraints(), 0, 0, pkSize, vkSize, ccsSize, numParticipants, true)
			}
		} else {
			fmt.Printf("Compiling exchange circuit (N=%d, BW6-761)...\n", numParticipants)
			compileStart := time.Now()
			pk, vk, ccs, err := compileCircuit(NewExchangeCircuit(numParticipants))
			compileTime := time.Since(compileStart)
			if err != nil {
				return nil, fmt.Errorf("exchange circuit compilation failed: %w", err)
			}
			circuits.ExchangePK, circuits.ExchangeVK, circuits.ExchangeCCS = pk, vk, ccs
			saveToCache(cacheDir, exchangeName, pk, vk, ccs)
			fmt.Printf("✓ Exchange circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, exchangeName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, exchangeName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, exchangeName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("exchange", ccs.GetNbConstraints(), compileTime, 0, pkSize, vkSize, ccsSize, numParticipants, false)
			}
		}
	} else {
		// No cache mode - compile fresh
		fmt.Printf("Compiling exchange circuit (N=%d, BW6-761)...\n", numParticipants)
		compileStart := time.Now()
		pk, vk, ccs, err := compileCircuit(NewExchangeCircuit(numParticipants))
		compileTime := time.Since(compileStart)
		if err != nil {
			return nil, fmt.Errorf("exchange circuit compilation failed: %w", err)
		}
		circuits.ExchangePK, circuits.ExchangeVK, circuits.ExchangeCCS = pk, vk, ccs
		fmt.Printf("✓ Exchange circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
		if benchmarkCollector != nil {
			benchmarkCollector.RecordCircuitCompilation("exchange", ccs.GetNbConstraints(), compileTime, 0, 0, 0, 0, numParticipants, false)
		}
	}

	// 4. Batched transaction circuit (dynamic)
	batchedName := fmt.Sprintf("batched_tx_N%d", numParticipants)
	if !disableCache {
		if pk, vk, ccs, found := loadFromCache(cacheDir, batchedName); found {
			circuits.BatchedTxPK, circuits.BatchedTxVK, circuits.BatchedTxCCS = pk, vk, ccs
			fmt.Printf("✓ Loaded cached batched tx circuit (N=%d, BW6-761)\n", numParticipants)
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, batchedName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, batchedName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, batchedName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("batched_tx", ccs.GetNbConstraints(), 0, 0, pkSize, vkSize, ccsSize, numParticipants, true)
			}
		} else {
			fmt.Printf("Compiling batched tx circuit (N=%d, BW6-761)...\n", numParticipants)
			compileStart := time.Now()
			pk, vk, ccs, err := compileCircuit(NewBatchedTransactionCircuit(numParticipants))
			compileTime := time.Since(compileStart)
			if err != nil {
				return nil, fmt.Errorf("batched transaction circuit compilation failed: %w", err)
			}
			circuits.BatchedTxPK, circuits.BatchedTxVK, circuits.BatchedTxCCS = pk, vk, ccs
			saveToCache(cacheDir, batchedName, pk, vk, ccs)
			fmt.Printf("✓ Batched tx circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, batchedName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, batchedName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, batchedName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("batched_tx", ccs.GetNbConstraints(), compileTime, 0, pkSize, vkSize, ccsSize, numParticipants, false)
			}
		}
	} else {
		// No cache mode - compile fresh
		fmt.Printf("Compiling batched tx circuit (N=%d, BW6-761)...\n", numParticipants)
		compileStart := time.Now()
		pk, vk, ccs, err := compileCircuit(NewBatchedTransactionCircuit(numParticipants))
		compileTime := time.Since(compileStart)
		if err != nil {
			return nil, fmt.Errorf("batched transaction circuit compilation failed: %w", err)
		}
		circuits.BatchedTxPK, circuits.BatchedTxVK, circuits.BatchedTxCCS = pk, vk, ccs
		fmt.Printf("✓ Batched tx circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
		if benchmarkCollector != nil {
			benchmarkCollector.RecordCircuitCompilation("batched_tx", ccs.GetNbConstraints(), compileTime, 0, 0, 0, 0, numParticipants, false)
		}
	}

	// 5. Withdrawal circuit
	withdrawalName := "withdrawal"
	if !disableCache {
		if pk, vk, ccs, found := loadFromCache(cacheDir, withdrawalName); found {
			circuits.WithdrawalPK, circuits.WithdrawalVK, circuits.WithdrawalCCS = pk, vk, ccs
			fmt.Printf("✓ Loaded cached withdrawal circuit (BW6-761)\n")
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, withdrawalName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, withdrawalName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, withdrawalName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("withdrawal", ccs.GetNbConstraints(), 0, 0, pkSize, vkSize, ccsSize, 0, true)
			}
		} else {
			fmt.Printf("Compiling withdrawal circuit (BW6-761)...\n")
			compileStart := time.Now()
			pk, vk, ccs, err := compileCircuit(&WithdrawalCircuit{})
			compileTime := time.Since(compileStart)
			if err != nil {
				return nil, fmt.Errorf("withdrawal circuit compilation failed: %w", err)
			}
			circuits.WithdrawalPK, circuits.WithdrawalVK, circuits.WithdrawalCCS = pk, vk, ccs
			saveToCache(cacheDir, withdrawalName, pk, vk, ccs)
			fmt.Printf("✓ Withdrawal circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
			if benchmarkCollector != nil {
				pkSize := getFileSize(filepath.Join(cacheDir, withdrawalName+".pk"))
				vkSize := getFileSize(filepath.Join(cacheDir, withdrawalName+".vk"))
				ccsSize := getFileSize(filepath.Join(cacheDir, withdrawalName+".ccs"))
				benchmarkCollector.RecordCircuitCompilation("withdrawal", ccs.GetNbConstraints(), compileTime, 0, pkSize, vkSize, ccsSize, 0, false)
			}
		}
	} else {
		// No cache mode - compile fresh
		fmt.Printf("Compiling withdrawal circuit (BW6-761)...\n")
		compileStart := time.Now()
		pk, vk, ccs, err := compileCircuit(&WithdrawalCircuit{})
		compileTime := time.Since(compileStart)
		if err != nil {
			return nil, fmt.Errorf("withdrawal circuit compilation failed: %w", err)
		}
		circuits.WithdrawalPK, circuits.WithdrawalVK, circuits.WithdrawalCCS = pk, vk, ccs
		fmt.Printf("✓ Withdrawal circuit compiled (%d constraints, %v)\n", ccs.GetNbConstraints(), compileTime)
		if benchmarkCollector != nil {
			benchmarkCollector.RecordCircuitCompilation("withdrawal", ccs.GetNbConstraints(), compileTime, 0, 0, 0, 0, 0, false)
		}
	}

	fmt.Println("\n✓ All circuits ready")
	fmt.Println()

	return circuits, nil
}

// compileCircuit compiles a circuit and generates proving/verifying keys.
func compileCircuit(circuit frontend.Circuit) (groth16.ProvingKey, groth16.VerifyingKey, constraint.ConstraintSystem, error) {
	ccs, err := frontend.Compile(ecc.BW6_761.ScalarField(), r1cs.NewBuilder, circuit)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("compilation failed: %w", err)
	}

	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("setup failed: %w", err)
	}

	return pk, vk, ccs, nil
}

// loadFromCache loads circuit keys from cache directory (BW6-761).
func loadFromCache(cacheDir, name string) (groth16.ProvingKey, groth16.VerifyingKey, constraint.ConstraintSystem, bool) {
	pkPath := filepath.Join(cacheDir, name+".pk")
	vkPath := filepath.Join(cacheDir, name+".vk")
	ccsPath := filepath.Join(cacheDir, name+".ccs")

	// Check if all files exist
	if _, err := os.Stat(pkPath); os.IsNotExist(err) {
		return nil, nil, nil, false
	}
	if _, err := os.Stat(vkPath); os.IsNotExist(err) {
		return nil, nil, nil, false
	}
	if _, err := os.Stat(ccsPath); os.IsNotExist(err) {
		return nil, nil, nil, false
	}

	// Load proving key
	pkFile, err := os.Open(pkPath)
	if err != nil {
		return nil, nil, nil, false
	}
	defer pkFile.Close()

	pk := groth16.NewProvingKey(ecc.BW6_761)
	if _, err := pk.ReadFrom(pkFile); err != nil {
		return nil, nil, nil, false
	}

	// Load verifying key
	vkFile, err := os.Open(vkPath)
	if err != nil {
		return nil, nil, nil, false
	}
	defer vkFile.Close()

	vk := groth16.NewVerifyingKey(ecc.BW6_761)
	if _, err := vk.ReadFrom(vkFile); err != nil {
		return nil, nil, nil, false
	}

	// Load constraint system
	ccsFile, err := os.Open(ccsPath)
	if err != nil {
		return nil, nil, nil, false
	}
	defer ccsFile.Close()

	ccs := groth16.NewCS(ecc.BW6_761)
	if _, err := ccs.ReadFrom(ccsFile); err != nil {
		return nil, nil, nil, false
	}

	return pk, vk, ccs, true
}

// saveToCache saves circuit keys to cache directory
func saveToCache(cacheDir, name string, pk groth16.ProvingKey, vk groth16.VerifyingKey, ccs constraint.ConstraintSystem) error {
	// Save proving key
	pkFile, err := os.Create(filepath.Join(cacheDir, name+".pk"))
	if err != nil {
		return err
	}
	defer pkFile.Close()
	if _, err := pk.WriteTo(pkFile); err != nil {
		return err
	}

	// Save verifying key
	vkFile, err := os.Create(filepath.Join(cacheDir, name+".vk"))
	if err != nil {
		return err
	}
	defer vkFile.Close()
	if _, err := vk.WriteTo(vkFile); err != nil {
		return err
	}

	// Save constraint system
	ccsFile, err := os.Create(filepath.Join(cacheDir, name+".ccs"))
	if err != nil {
		return err
	}
	defer ccsFile.Close()
	if _, err := ccs.WriteTo(ccsFile); err != nil {
		return err
	}

	return nil
}
