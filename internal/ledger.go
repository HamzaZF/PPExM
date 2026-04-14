// Package main - Ledger and Merkle tree implementation
//
// This file implements:
// - Merkle tree for commitment tracking (depth 10, MiMC-based)
// - Phase-aware ledger for protocol state management
// - Commitment and serial number tracking
// - Proof verification infrastructure
package internal

import (
	"bytes"
	"fmt"
	"math/big"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	mimcNative "github.com/consensys/gnark-crypto/ecc/bw6-761/fr/mimc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
)

// ═══════════════════════════════════════════════════════════════════════════
// Constants
// ═══════════════════════════════════════════════════════════════════════════

const (
	// MerkleDepth defines the fixed depth of the Merkle tree.
	// Depth 10 supports 2^10 = 1,024 commitments.
	MerkleDepth = 13

	// MerkleCapacity is the maximum number of leaves.
	MerkleCapacity = 1 << MerkleDepth // 1024
)

// ═══════════════════════════════════════════════════════════════════════════
// Merkle Tree Implementation
// ═══════════════════════════════════════════════════════════════════════════

// MerkleTree represents a fixed-depth binary Merkle tree for commitment storage.
// All commitments and nodes are stored as FieldElement48 (48-byte field elements).
type MerkleTree struct {
	nodes     []FieldElement48 // All tree nodes in breadth-first order
	leaves    []FieldElement48 // Actual commitment values (field elements)
	leafCount int              // Number of commitments added
}

// NewMerkleTree creates a new empty Merkle tree of fixed depth.
func NewMerkleTree() *MerkleTree {
	totalNodes := (1 << (MerkleDepth + 1)) - 1

	mt := &MerkleTree{
		nodes:     make([]FieldElement48, totalNodes),
		leaves:    make([]FieldElement48, 0, MerkleCapacity),
		leafCount: 0,
	}

	// Initialize all leaf nodes with zero field elements
	var zeroElem FieldElement48 // Zero-initialized array
	startIdx := (1 << MerkleDepth) - 1
	for i := range MerkleCapacity {
		mt.nodes[startIdx+i] = zeroElem
	}

	// Build tree from leaves up to root with zero hashes
	mt.recomputeTree()

	return mt
}

// AddCommitment adds a new commitment to the tree and updates the root.
func (mt *MerkleTree) AddCommitment(commitment FieldElement48) error {
	if mt.leafCount >= MerkleCapacity {
		return fmt.Errorf("merkle tree at capacity (%d commitments)", MerkleCapacity)
	}

	mt.leaves = append(mt.leaves, commitment)

	// Update node in tree structure
	leafNodeIdx := (1 << MerkleDepth) - 1 + mt.leafCount
	mt.nodes[leafNodeIdx] = commitment

	mt.leafCount++

	// Recompute affected path to root
	mt.updatePath(mt.leafCount - 1)

	return nil
}

// GetRoot returns the current Merkle root as FieldElement48.
func (mt *MerkleTree) GetRoot() FieldElement48 {
	return mt.nodes[0]
}

// GetMembershipProof generates a membership proof for a commitment at the given index.
// Returns the authentication path (as FieldElement48) and direction bits (0=left, 1=right).
func (mt *MerkleTree) GetMembershipProof(leafIndex int) ([]FieldElement48, []int, error) {
	if leafIndex < 0 || leafIndex >= mt.leafCount {
		return nil, nil, fmt.Errorf("invalid leaf index %d (tree has %d leaves)", leafIndex, mt.leafCount)
	}

	path := make([]FieldElement48, MerkleDepth)
	directions := make([]int, MerkleDepth)

	nodeIdx := (1 << MerkleDepth) - 1 + leafIndex

	for level := range MerkleDepth {
		isRightChild := (nodeIdx % 2) == 0

		var siblingIdx int
		if isRightChild {
			siblingIdx = nodeIdx - 1
			directions[level] = 1
		} else {
			siblingIdx = nodeIdx + 1
			directions[level] = 0
		}

		path[level] = mt.nodes[siblingIdx]
		nodeIdx = (nodeIdx - 1) / 2
	}

	return path, directions, nil
}

// VerifyMembershipProof verifies that a commitment is in the tree.
func (mt *MerkleTree) VerifyMembershipProof(commitment FieldElement48, path []FieldElement48, directions []int, root FieldElement48) bool {
	if len(path) != MerkleDepth || len(directions) != MerkleDepth {
		return false
	}

	currentHash := commitment

	for i := range MerkleDepth {
		hasher := mimcNative.NewMiMC()

		if directions[i] == 0 {
			hasher.Write(currentHash[:])
			hasher.Write(path[i][:])
		} else {
			hasher.Write(path[i][:])
			hasher.Write(currentHash[:])
		}

		hashOutput := hasher.Sum(nil)
		currentHash = NewFieldElement48FromBytes(hashOutput)
	}

	return currentHash.Equal(root)
}

// FindCommitmentIndex finds the index of a commitment in the tree.
func (mt *MerkleTree) FindCommitmentIndex(commitment FieldElement48) int {
	for i := range mt.leafCount {
		if mt.leaves[i].Equal(commitment) {
			return i
		}
	}
	return -1
}

// GetLeafCount returns the number of commitments in the tree.
func (mt *MerkleTree) GetLeafCount() int {
	return mt.leafCount
}

// updatePath updates the path from a leaf to the root after insertion.
func (mt *MerkleTree) updatePath(leafIndex int) {
	nodeIdx := (1 << MerkleDepth) - 1 + leafIndex

	for range MerkleDepth {
		parentIdx := (nodeIdx - 1) / 2
		isRightChild := (nodeIdx % 2) == 0

		var leftChild, rightChild int
		if isRightChild {
			leftChild = nodeIdx - 1
			rightChild = nodeIdx
		} else {
			leftChild = nodeIdx
			rightChild = nodeIdx + 1
		}

		hasher := mimcNative.NewMiMC()
		hasher.Write(mt.nodes[leftChild][:])
		hasher.Write(mt.nodes[rightChild][:])
		hashOutput := hasher.Sum(nil)
		mt.nodes[parentIdx] = NewFieldElement48FromBytes(hashOutput)

		nodeIdx = parentIdx
	}
}

// recomputeTree rebuilds the entire tree from leaves.
func (mt *MerkleTree) recomputeTree() {
	for level := MerkleDepth - 1; level >= 0; level-- {
		levelStart := (1 << level) - 1
		levelSize := 1 << level

		for i := range levelSize {
			parentIdx := levelStart + i
			leftChildIdx := 2*parentIdx + 1
			rightChildIdx := 2*parentIdx + 2

			hasher := mimcNative.NewMiMC()
			hasher.Write(mt.nodes[leftChildIdx][:])
			hasher.Write(mt.nodes[rightChildIdx][:])
			hashOutput := hasher.Sum(nil)
			mt.nodes[parentIdx] = NewFieldElement48FromBytes(hashOutput)
		}
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// Ledger Implementation
// ═══════════════════════════════════════════════════════════════════════════

// Ledger maintains the global protocol state and acts as a public bulletin board.
type Ledger struct {
	// Merkle Trees for Commitments
	CmList     *MerkleTree // Permanent commitment Merkle tree
	CmListTemp *MerkleTree // Temporary commitment Merkle tree (used during auctions)

	// Serial Number Lists (all as FieldElement48)
	SnList     []FieldElement48 // Permanent serial number list
	SnListTemp []FieldElement48 // Temporary serial number list

	// Transaction Lists
	TxList     []*Transaction // Permanent transaction list
	TxListTemp []*Transaction // Temporary transaction list

	// Auxiliary Data Storage (for proof verification public inputs)
	// Maps commitment -> encrypted data used in proofs
	AuxList map[FieldElement48][7]*big.Int // CmIn -> CAux (registration encrypted data)

	// Phase management
	CurrentPhase Phase

	// Public key registry (bulletin board for key exchange)
	nodeDHKeys map[string]*bls12377.G1Affine // nodeID -> DH public key (for encryption)

	// Auctioneer identification
	auctioneerID string

	// Circuit keys for verification
	circuits *Circuits

	// Benchmark collector (optional, for performance measurement)
	BenchmarkCollector *BenchmarkCollector
}

// NewLedger creates a new ledger instance.
func NewLedger() *Ledger {
	return &Ledger{
		// Merkle trees for commitments
		CmList:     NewMerkleTree(),
		CmListTemp: NewMerkleTree(),

		// Serial number lists
		SnList:     make([]FieldElement48, 0),
		SnListTemp: make([]FieldElement48, 0),

		// Transaction lists
		TxList:     make([]*Transaction, 0),
		TxListTemp: make([]*Transaction, 0),

		// Auxiliary data storage
		AuxList: make(map[FieldElement48][7]*big.Int),

		// State management
		CurrentPhase: PhaseSetup,
		nodeDHKeys:   make(map[string]*bls12377.G1Affine),
	}
}

// SetCircuits sets the compiled circuits for proof verification.
func (l *Ledger) SetCircuits(circuits *Circuits) {
	l.circuits = circuits
}

// RegisterNodeKeys publishes a node's DH public key to the ledger.
func (l *Ledger) RegisterNodeKeys(nodeID string, dhPub *bls12377.G1Affine) {
	l.nodeDHKeys[nodeID] = dhPub
}

// GetNodeDHKey retrieves a node's DH public key from the ledger.
func (l *Ledger) GetNodeDHKey(nodeID string) (*bls12377.G1Affine, error) {
	key, exists := l.nodeDHKeys[nodeID]
	if !exists {
		return nil, fmt.Errorf("no DH key found for node %s", nodeID)
	}
	return key, nil
}

// SetAuctioneer designates which node is the auctioneer.
func (l *Ledger) SetAuctioneer(auctioneerID string) {
	l.auctioneerID = auctioneerID
}

// GetAuctioneerID returns the auctioneer's node ID.
func (l *Ledger) GetAuctioneerID() string {
	return l.auctioneerID
}

// TransitionToPhase moves the ledger to a new protocol phase.
func (l *Ledger) TransitionToPhase(newPhase Phase) error {
	// Validate phase transition
	if newPhase <= l.CurrentPhase {
		return fmt.Errorf("invalid phase transition: %s -> %s", l.CurrentPhase, newPhase)
	}

	l.CurrentPhase = newPhase
	return nil
}

// GetCurrentPhase returns the current protocol phase.
func (l *Ledger) GetCurrentPhase() Phase {
	return l.CurrentPhase
}

// AddCommitment adds a note commitment to the permanent Merkle tree (CmList).
func (l *Ledger) AddCommitment(commitment FieldElement48) error {
	return l.CmList.AddCommitment(commitment)
}

// AddSerialNumber adds a serial number to the spent list.
func (l *Ledger) AddSerialNumber(serialNumber FieldElement48) error {
	// Check for double-spending
	if l.HasSerialNumber(serialNumber) {
		return fmt.Errorf("double-spend detected: serial number already exists")
	}

	l.SnList = append(l.SnList, serialNumber)
	return nil
}

// HasSerialNumber checks if a serial number exists in the ledger.
// Checks both SnList (permanent) and SnListTemp (temporary).
func (l *Ledger) HasSerialNumber(serialNumber FieldElement48) bool {
	// Check permanent list
	for _, sn := range l.SnList {
		if sn.Equal(serialNumber) {
			return true
		}
	}

	// Check temporary list
	for _, sn := range l.SnListTemp {
		if sn.Equal(serialNumber) {
			return true
		}
	}

	return false
}

// GetMerkleRoot returns the current permanent Merkle tree root (CmList).
func (l *Ledger) GetMerkleRoot() FieldElement48 {
	return l.CmList.GetRoot()
}

// GetMerkleProof generates a Merkle membership proof for a commitment in CmList.
func (l *Ledger) GetMerkleProof(commitment FieldElement48) ([]FieldElement48, []int, error) {
	// Find commitment index
	index := l.CmList.FindCommitmentIndex(commitment)
	if index < 0 {
		return nil, nil, fmt.Errorf("commitment not found in tree")
	}

	return l.CmList.GetMembershipProof(index)
}

// GetMerkleProofByIndex generates a Merkle proof for a commitment at a specific index.
func (l *Ledger) GetMerkleProofByIndex(index int) ([]FieldElement48, []int, error) {
	return l.CmList.GetMembershipProof(index)
}

// InitializeWithBaseNotes initializes the Merkle tree with base note commitments.
func (l *Ledger) InitializeWithBaseNotes(baseNotes []*Note) error {
	for _, note := range baseNotes {
		if err := l.AddCommitment(note.Cm); err != nil {
			return fmt.Errorf("failed to add base note commitment: %w", err)
		}
	}
	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Temporary List Management
// ═══════════════════════════════════════════════════════════════════════════

// AddCommitmentTemp adds a commitment to the temporary Merkle tree (used during auctions).
func (l *Ledger) AddCommitmentTemp(commitment FieldElement48) error {
	return l.CmListTemp.AddCommitment(commitment)
}

// AddSerialNumberTemp adds a serial number to the temporary list (used during auctions).
func (l *Ledger) AddSerialNumberTemp(serialNumber FieldElement48) error {
	// Check for double-spending (checks both permanent and temporary lists)
	if l.HasSerialNumber(serialNumber) {
		return fmt.Errorf("double-spend detected: serial number already exists")
	}

	l.SnListTemp = append(l.SnListTemp, serialNumber)
	return nil
}

// AddTransactionTemp adds a transaction to the temporary list.
func (l *Ledger) AddTransactionTemp(tx *Transaction) error {
	l.TxListTemp = append(l.TxListTemp, tx)
	return nil
}

// AddTransaction adds a transaction to the permanent list.
func (l *Ledger) AddTransaction(tx *Transaction) error {
	l.TxList = append(l.TxList, tx)
	return nil
}

// SubmitTransaction verifies and accepts a transaction to the ledger.
// This is the proper way to add transactions - verifies proof before accepting.
// Adds commitments and serial numbers to PERMANENT lists.
func (l *Ledger) SubmitTransaction(tx *Transaction) error {
	// 1. Verify the transaction proof
	if l.circuits != nil && l.circuits.TransactionVK != nil {
		if err := l.verifyTransactionProof(tx); err != nil {
			return fmt.Errorf("invalid transaction proof: %w", err)
		}
	}

	// 2. Check for double-spending
	if l.HasSerialNumber(tx.SnOld) {
		return fmt.Errorf("double-spend detected: serial number already exists")
	}

	// 3. Add serial number to prevent double-spending
	if err := l.AddSerialNumber(tx.SnOld); err != nil {
		return fmt.Errorf("failed to add serial number: %w", err)
	}

	// 4. Add new commitment to Merkle tree
	if err := l.AddCommitment(tx.CmNew); err != nil {
		return fmt.Errorf("failed to add commitment: %w", err)
	}

	// 5. Add transaction to permanent list
	if err := l.AddTransaction(tx); err != nil {
		return fmt.Errorf("failed to add transaction: %w", err)
	}

	return nil
}

// SubmitTransactionToTemp verifies and accepts a registration transaction.
// This is used during Phase 2 (Registration) where:
// - Old serial number goes to PERMANENT SnList (marks base note as spent)
// - New commitment goes to TEMPORARY CmListTemp (creates registration note)
// - Transaction goes to PERMANENT TxList (for audit trail)
// This enables small Merkle tree optimization in exchange phase.
func (l *Ledger) SubmitTransactionToTemp(tx *Transaction) error {
	// 1. Verify the transaction proof
	if l.circuits != nil && l.circuits.TransactionVK != nil {
		if err := l.verifyTransactionProof(tx); err != nil {
			return fmt.Errorf("invalid transaction proof: %w", err)
		}
	}

	// 2. Check for double-spending
	if l.HasSerialNumber(tx.SnOld) {
		return fmt.Errorf("double-spend detected: serial number already exists")
	}

	// 3. Add serial number to PERMANENT list (base note consumed from CmList)
	if err := l.AddSerialNumber(tx.SnOld); err != nil {
		return fmt.Errorf("failed to add serial number: %w", err)
	}

	// 4. Add new commitment to TEMPORARY Merkle tree (registration note)
	if err := l.AddCommitmentTemp(tx.CmNew); err != nil {
		return fmt.Errorf("failed to add commitment to temp: %w", err)
	}

	// 5. Add transaction to PERMANENT list (audit trail)
	if err := l.AddTransaction(tx); err != nil {
		return fmt.Errorf("failed to add transaction: %w", err)
	}

	return nil
}

// verifyTransactionProof verifies a transaction's ZK proof.
func (l *Ledger) verifyTransactionProof(tx *Transaction) error {
	// Build public witness from transaction
	publicInputs := make(map[string]interface{})
	publicInputs["SnOld"] = tx.SnOld.ToBigInt().String()
	publicInputs["CmNew"] = tx.CmNew.ToBigInt().String()
	publicInputs["MerkleRoot"] = tx.MerkleRoot.ToBigInt().String()

	// CNew array
	for i := 0; i < 6; i++ {
		publicInputs[fmt.Sprintf("CNew[%d]", i)] = tx.CNew[i].String()
	}

	// DH points
	var g1Jac, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Jac)

	publicInputs["G"] = map[string]string{
		"X": g.X.String(),
		"Y": g.Y.String(),
	}
	publicInputs["G_b"] = map[string]string{
		"X": tx.G_b.X.String(),
		"Y": tx.G_b.Y.String(),
	}
	publicInputs["G_r"] = map[string]string{
		"X": tx.G_r.X.String(),
		"Y": tx.G_r.Y.String(),
	}

	// Parse proof
	proof := groth16.NewProof(ecc.BW6_761)
	if _, err := proof.ReadFrom(bytes.NewReader(tx.Proof)); err != nil {
		return fmt.Errorf("failed to parse proof: %w", err)
	}

	// Build public witness
	assignment := &TransactionCircuit{
		SnOld:      publicInputs["SnOld"].(string),
		CmNew:      publicInputs["CmNew"].(string),
		MerkleRoot: publicInputs["MerkleRoot"].(string),
	}
	for i := 0; i < 6; i++ {
		assignment.CNew[i] = publicInputs[fmt.Sprintf("CNew[%d]", i)].(string)
	}
	assignment.G = ToGnarkG1(g)
	assignment.G_b = ToGnarkG1(*tx.G_b)
	assignment.G_r = ToGnarkG1(*tx.G_r)

	publicWitness, err := frontend.NewWitness(assignment, ecc.BW6_761.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return fmt.Errorf("failed to build public witness: %w", err)
	}

	// Verify proof
	verifyStart := time.Now()
	if err := groth16.Verify(proof, l.circuits.TransactionVK, publicWitness); err != nil {
		return fmt.Errorf("proof verification failed: %w", err)
	}
	verifyTime := time.Since(verifyStart)

	// Record verification time
	if l.BenchmarkCollector != nil {
		l.BenchmarkCollector.RecordVerification("transaction", verifyTime)
	}

	return nil
}

// FinalizeAuction moves temporary lists to permanent lists and clears temporary storage.
// This commits the auction results permanently to the ledger.
func (l *Ledger) FinalizeAuction() error {
	// 1. Move temporary serial numbers to permanent list
	// This marks all registration notes (n_in) as permanently spent
	l.SnList = append(l.SnList, l.SnListTemp...)

	// 2. Move temporary transactions to permanent list (audit trail)
	l.TxList = append(l.TxList, l.TxListTemp...)

	// 3. Clear temporary lists for next auction
	// Note: CmListTemp commitments are NOT moved to CmList
	// They are intermediate registration notes that have been spent
	// Output notes were added directly to CmList during createOutputTransactions
	l.CmListTemp = NewMerkleTree()
	l.SnListTemp = make([]FieldElement48, 0)
	l.TxListTemp = make([]*Transaction, 0)

	fmt.Printf("✓ Auction finalized: %d total SNs, %d total commitments, %d total transactions\n",
		len(l.SnList), l.CmList.GetLeafCount(), len(l.TxList))

	return nil
}

// ClearTemporaryLists clears all temporary lists without finalizing.
// Used for rollback in case of auction failure.
func (l *Ledger) ClearTemporaryLists() {
	l.CmListTemp = NewMerkleTree() // Create fresh Merkle tree
	l.SnListTemp = make([]FieldElement48, 0)
	l.TxListTemp = make([]*Transaction, 0)
}

// GetCommitmentCount returns the total number of commitments (permanent + temporary).
func (l *Ledger) GetCommitmentCount() int {
	return l.CmList.GetLeafCount() + l.CmListTemp.GetLeafCount()
}

// GetSerialNumberCount returns the total number of serial numbers (permanent + temporary).
func (l *Ledger) GetSerialNumberCount() int {
	return len(l.SnList) + len(l.SnListTemp)
}

// GetTransactionCount returns the total number of transactions (permanent + temporary).
func (l *Ledger) GetTransactionCount() int {
	return len(l.TxList) + len(l.TxListTemp)
}

// StoreAuxData stores auxiliary encrypted data indexed by commitment.
// This is used for registration proofs where CAux is a public input.
func (l *Ledger) StoreAuxData(cmIn FieldElement48, cAux [7]*big.Int) {
	l.AuxList[cmIn] = cAux
}

// GetAuxData retrieves auxiliary encrypted data for a given commitment.
// Returns nil if no data exists for this commitment.
func (l *Ledger) GetAuxData(cmIn FieldElement48) ([7]*big.Int, bool) {
	data, exists := l.AuxList[cmIn]
	return data, exists
}

// ═══════════════════════════════════════════════════════════════════════════
// Withdrawal Management (Phase 5)
// ═══════════════════════════════════════════════════════════════════════════

// SubmitWithdrawal verifies and accepts a withdrawal request.
// Used when the auctioneer fails to execute the auction (dishonest auctioneer scenario).
//
// Verification workflow:
// 1. Verify withdrawal proof (proves CAux authorship, SkOut knowledge, RegSn correctness)
// 2. Verify transaction proof (registrationNote → outputNote)
// 3. Check registration note exists in CmListTemp
// 4. Check RegSn not already used (double-withdrawal prevention)
// 5. Add RegSn to SnListTemp (marks registration as spent)
// 6. Add CmOut to CmList (creates output note)
//
// Both proofs must be valid before any state changes (atomic verification).
func (l *Ledger) SubmitWithdrawal(withdrawal *Withdrawal) error {
	// 1. Verify withdrawal proof first
	if l.circuits != nil && l.circuits.WithdrawalVK != nil {
		if err := l.verifyWithdrawalProof(withdrawal); err != nil {
			return fmt.Errorf("invalid withdrawal proof: %w", err)
		}
	}

	// 2. Check registration note exists in CmListTemp
	regNoteIndex := l.CmListTemp.FindCommitmentIndex(withdrawal.RegCm)
	if regNoteIndex < 0 {
		return fmt.Errorf("registration note not found in temp tree (RegCm: %x...)", withdrawal.RegCm[:8])
	}

	// 3. Verify transaction proof (registrationNote → outputNote)
	// Transaction uses CmListTemp as Merkle root
	if l.circuits != nil && l.circuits.TransactionVK != nil {
		if err := l.verifyTransactionProof(withdrawal.Tx); err != nil {
			return fmt.Errorf("invalid withdrawal transaction proof: %w", err)
		}
	}

	// 4. Check RegSn (tx.SnOld) not already used
	if l.HasSerialNumber(withdrawal.Tx.SnOld) {
		return fmt.Errorf("double-withdrawal detected: registration already withdrawn")
	}

	// 5. Add RegSn to temporary list (marks registration note as spent)
	if err := l.AddSerialNumberTemp(withdrawal.Tx.SnOld); err != nil {
		return fmt.Errorf("failed to add withdrawal serial number: %w", err)
	}

	// 6. Add output commitment to PERMANENT list (creates output note)
	if err := l.AddCommitment(withdrawal.Tx.CmNew); err != nil {
		return fmt.Errorf("failed to add withdrawal output commitment: %w", err)
	}

	// 7. Add transaction to PERMANENT list (audit trail)
	if err := l.AddTransaction(withdrawal.Tx); err != nil {
		return fmt.Errorf("failed to add withdrawal transaction: %w", err)
	}

	return nil
}

// verifyWithdrawalProof verifies a withdrawal proof.
// Only requires public inputs: RegSn, PkOut, CAux, DH points.
func (l *Ledger) verifyWithdrawalProof(withdrawal *Withdrawal) error {
	var g1Gen, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Gen)

	// Get CAux from ledger
	cAux, exists := l.GetAuxData(withdrawal.RegCm)
	if !exists {
		return fmt.Errorf("CAux not found for registration commitment %x...", withdrawal.RegCm[:8])
	}

	// Get auctioneer DH key
	auctioneerDHKey, err := l.GetNodeDHKey(l.auctioneerID)
	if err != nil {
		return fmt.Errorf("failed to get auctioneer DH key: %w", err)
	}

	// Build public witness (only public inputs: RegSn, PkOut, CAux, DH points)
	assignment := &WithdrawalCircuit{
		RegSn: withdrawal.Tx.SnOld.ToBigInt().String(),
		PkOut: withdrawal.PkOut.ToBigInt().String(), // Output note owner (public input)
		G:     ToGnarkG1(g),
		G_b:   ToGnarkG1(*auctioneerDHKey),
		G_r:   ToGnarkG1(*withdrawal.DHPublicKey),
	}

	// Set CAux ciphertext (public input)
	for i := 0; i < 7; i++ {
		assignment.CAux[i] = cAux[i].String()
	}

	publicWitness, err := frontend.NewWitness(assignment, ecc.BW6_761.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return fmt.Errorf("failed to build public witness: %w", err)
	}

	// Parse and verify proof
	proof := groth16.NewProof(ecc.BW6_761)
	if _, err := proof.ReadFrom(bytes.NewReader(withdrawal.WithdrawalProof)); err != nil {
		return fmt.Errorf("failed to parse proof: %w", err)
	}

	verifyStart := time.Now()
	if err := groth16.Verify(proof, l.circuits.WithdrawalVK, publicWitness); err != nil {
		return fmt.Errorf("proof verification failed: %w", err)
	}
	verifyTime := time.Since(verifyStart)

	// Record verification time
	if l.BenchmarkCollector != nil {
		l.BenchmarkCollector.RecordVerification("withdrawal", verifyTime)
	}

	return nil
}
