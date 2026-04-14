// Package main - Node implementation
//
// This file implements the core Node abstraction that can act as either:
// - Participant: Submits orders, receives results
// - Auctioneer: Collects Registrations, runs auction, distributes results
//
// All protocol logic (Algorithms 1-4) is implemented here.
package internal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	bls12377_fr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	bw6761fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	mimcNative "github.com/consensys/gnark-crypto/ecc/bw6-761/fr/mimc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"

	"protocol_prod/risc0_go"
)

// ═══════════════════════════════════════════════════════════════════════════
// Node Structure
// ═══════════════════════════════════════════════════════════════════════════

// Node represents a participant or auctioneer in the protocol.
type Node struct {
	// Identity
	Id   string
	role Role

	// Cryptographic keys
	dhPrivateKey *bls12377_fr.Element
	dhPublicKey  *bls12377.G1Affine

	// Protocol state
	CurrentPhase     Phase
	coins            *big.Int
	energy           *big.Int
	BaseNote         *Note
	baseNoteKey      FieldElement48 // Secret key as 48-byte field element
	registrationNote *Note

	// For participants: auctioneer info
	auctioneerAddress string

	// For auctioneer: collected data
	Registrations        []*Registration
	participantDHPublics []*bls12377.G1Affine
	ledger               *Ledger

	// Compiled circuits
	circuits *Circuits

	// Registration keys
	skIn  *big.Int
	pkIn  FieldElement48 // Public key as 48-byte field element
	skOut *big.Int
	pkOut FieldElement48 // Public key as 48-byte field element

	// Benchmark collector
	BenchmarkCollector *BenchmarkCollector
}

// ═══════════════════════════════════════════════════════════════════════════
// Node Constructors
// ═══════════════════════════════════════════════════════════════════════════

// NewParticipantNode creates a new participant node.
func NewParticipantNode(id string, auctioneerAddr string, initialCoins, initialEnergy *big.Int, circuits *Circuits, ledger *Ledger) (*Node, error) {
	dhPriv, dhPub, err := GenerateDHKeys()
	if err != nil {
		return nil, fmt.Errorf("DH key generation failed: %w", err)
	}

	return &Node{
		Id:                id,
		role:              RoleParticipant,
		dhPrivateKey:      dhPriv,
		dhPublicKey:       dhPub,
		CurrentPhase:      PhaseSetup,
		coins:             new(big.Int).Set(initialCoins),
		energy:            new(big.Int).Set(initialEnergy),
		auctioneerAddress: auctioneerAddr,
		circuits:          circuits,
		ledger:            ledger,
	}, nil
}

// NewAuctioneerNode creates a new auctioneer node.
func NewAuctioneerNode(id string, circuits *Circuits, ledger *Ledger) (*Node, error) {
	dhPriv, dhPub, err := GenerateDHKeys()
	if err != nil {
		return nil, fmt.Errorf("DH key generation failed: %w", err)
	}

	return &Node{
		Id:                   id,
		role:                 RoleAuctioneer,
		dhPrivateKey:         dhPriv,
		dhPublicKey:          dhPub,
		CurrentPhase:         PhaseSetup,
		Registrations:        make([]*Registration, 0),
		participantDHPublics: make([]*bls12377.G1Affine, 0),
		ledger:               ledger,
		circuits:             circuits,
	}, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Node Initialization
// ═══════════════════════════════════════════════════════════════════════════

// Initialize sets up the node's cryptographic state and publishes keys to ledger.
func (n *Node) Initialize() error {
	if n.role == RoleParticipant {
		// Create base note for participant
		// Generate random field element for secret key (48 bytes)
		baseNoteKey := NewFieldElement48Random()

		// Generate random field elements for rho and rand (48 bytes each)
		rho := NewFieldElement48Random()
		rand := NewFieldElement48Random()

		// Compute owner public key from secret key
		owner := ComputePublicKeyFromSecret(baseNoteKey) // Returns FieldElement48

		// Compute commitment
		cm := ComputeNoteCommitment(n.coins, n.energy, owner, rho, rand)

		n.BaseNote = &Note{
			Coins:  new(big.Int).Set(n.coins),
			Energy: new(big.Int).Set(n.energy),
			Owner:  owner,
			Rho:    rho,
			Rand:   rand,
			Cm:     cm,
		}
		n.baseNoteKey = baseNoteKey
	}

	// Publish public keys to ledger (bulletin board)
	if n.ledger != nil {
		n.ledger.RegisterNodeKeys(n.Id, n.dhPublicKey)

		// If this is the auctioneer, register it
		if n.role == RoleAuctioneer {
			n.ledger.SetAuctioneer(n.Id)
		}
	}

	n.CurrentPhase = PhaseSetup
	return nil
}

// GetPublicKey returns the node's DH public key.
func (n *Node) GetPublicKey() *bls12377.G1Affine {
	return n.dhPublicKey
}

// TransitionToPhase updates the node's current phase.
func (n *Node) TransitionToPhase(newPhase Phase) error {
	if newPhase <= n.CurrentPhase {
		return fmt.Errorf("invalid phase transition: %s -> %s", n.CurrentPhase, newPhase)
	}
	n.CurrentPhase = newPhase
	return nil
}

// CreateTransaction creates a transaction to a specific peer.
// The peer's DH public key is automatically retrieved from the ledger.
func (n *Node) CreateTransaction(
	peerID string,
	oldNote *Note,
	oldSecretKey FieldElement48,
	newOwnerPk FieldElement48,
	coins, energy *big.Int,
) (*Transaction, error) {
	// Get peer's DH public key from ledger
	peerDHKey, err := n.ledger.GetNodeDHKey(peerID)
	if err != nil {
		return nil, fmt.Errorf("cannot send to peer %s: %w", peerID, err)
	}

	// Validate DH key is valid
	if peerDHKey.IsInfinity() {
		return nil, fmt.Errorf("peer %s has invalid DH key (point at infinity)", peerID)
	}
	if !peerDHKey.IsOnCurve() {
		return nil, fmt.Errorf("peer %s has invalid DH key (not on curve)", peerID)
	}

	// Get Merkle proof
	merkleRoot := n.ledger.GetMerkleRoot()
	merklePath, merkleIndices, err := n.ledger.GetMerkleProof(oldNote.Cm)
	if err != nil {
		return nil, fmt.Errorf("failed to get Merkle proof: %w", err)
	}

	// Create transaction encrypted for peer
	return n.createTransaction(
		oldNote,
		oldSecretKey,
		newOwnerPk,
		coins,
		energy,
		merkleRoot,
		merklePath,
		merkleIndices,
		peerDHKey,
	)
}

// ═══════════════════════════════════════════════════════════════════════════
// Participant Methods - Algorithm 2 (Registration)
// ═══════════════════════════════════════════════════════════════════════════

// SubmitOrder creates a registration for an order (Algorithm 2).
func (n *Node) SubmitOrder(order Order) (*Registration, error) {
	if n.role != RoleParticipant {
		return nil, fmt.Errorf("only participants can submit orders")
	}
	if n.CurrentPhase != PhaseRegistration {
		return nil, fmt.Errorf("not in registration phase")
	}

	// Validate order inputs
	if order.Price == nil || order.Price.Sign() <= 0 {
		return nil, fmt.Errorf("order price must be positive, got: %v", order.Price)
	}
	if order.Quantity == nil || order.Quantity.Sign() <= 0 {
		return nil, fmt.Errorf("order quantity must be positive, got: %v", order.Quantity)
	}

	// Validate participant has sufficient balance
	if order.Type == OrderBuy {
		maxCost := new(big.Int).Mul(order.Price, order.Quantity)
		if n.coins.Cmp(maxCost) < 0 {
			return nil, fmt.Errorf("insufficient coins: have %s, need %s for max cost", n.coins, maxCost)
		}
	} else if order.Type == OrderSell {
		if n.energy.Cmp(order.Quantity) < 0 {
			return nil, fmt.Errorf("insufficient energy: have %s, need %s", n.energy, order.Quantity)
		}
	}

	// Get auctioneer's DH key from ledger
	auctioneerID := n.ledger.GetAuctioneerID()
	if auctioneerID == "" {
		return nil, fmt.Errorf("no auctioneer registered in ledger")
	}

	auctioneerDHKey, err := n.ledger.GetNodeDHKey(auctioneerID)
	if err != nil {
		return nil, fmt.Errorf("failed to get auctioneer key: %w", err)
	}

	// Step 1: Generate sk^in, pk^in = MiMC(sk^in)
	var skIn bls12377_fr.Element
	skIn.SetRandom()
	skInBigInt := skIn.BigInt(new(big.Int))
	pkIn := ComputePublicKeyFromBigInt(skInBigInt) // Returns FieldElement48

	// Step 2: Generate sk^out, pk^out = MiMC(sk^out)
	var skOut bls12377_fr.Element
	skOut.SetRandom()
	skOutBigInt := skOut.BigInt(new(big.Int))
	pkOut := ComputePublicKeyFromBigInt(skOutBigInt) // Returns FieldElement48

	// Save for later phases
	n.skIn = skInBigInt
	n.pkIn = pkIn // FieldElement48 (48 bytes)
	n.skOut = skOutBigInt
	n.pkOut = pkOut // FieldElement48 (48 bytes)

	// Step 3: Create transaction (Algorithm 1)
	merkleRoot := n.ledger.GetMerkleRoot()
	merklePath, merkleIndices, err := n.ledger.GetMerkleProof(n.BaseNote.Cm)
	if err != nil {
		return nil, fmt.Errorf("failed to get Merkle proof: %w", err)
	}

	// Step 3b: Compute DH shared secret with auctioneer (used in transaction)
	sharedSecret := ComputeDHSharedSecret(n.dhPrivateKey, auctioneerDHKey)

	txIn, err := n.createTransaction(n.BaseNote, n.baseNoteKey, pkIn, n.coins, n.energy, merkleRoot, merklePath, merkleIndices, auctioneerDHKey)
	if err != nil {
		return nil, fmt.Errorf("transaction creation failed: %w", err)
	}

	// Decrypt the new note from CNew to get rho and rand for registration proof
	decryptedNote, err := DecryptCircuitCiphertextFromSender(txIn.CNew, sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt own transaction: %w", err)
	}

	// Store for later phases
	n.registrationNote = decryptedNote

	// Step 5: Encrypt registration data (pkOut, skIn, price, coins, energy, role, quantity)
	ciphertext := EncryptRegistrationData(
		sharedSecret,
		n.pkOut,
		n.skIn,
		order.Price,
		n.coins,
		n.energy,
		int64(order.Type),
		order.Quantity.Int64(),
	)

	// Step 6: Generate registration proof (Algorithm 2)
	registrationProof, err := n.generateRegistrationProof(decryptedNote, order, ciphertext, sharedSecret, auctioneerDHKey)
	if err != nil {
		return nil, fmt.Errorf("registration proof generation failed: %w", err)
	}

	// Step 7: Create registration package
	registration := &Registration{
		Tx:          txIn, // Full registration transaction
		Ciphertext:  ciphertext,
		RegProof:    registrationProof,
		DHPublicKey: n.dhPublicKey,
	}

	return registration, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Participant Methods - Withdrawal (Phase 5)
// ═══════════════════════════════════════════════════════════════════════════

// Withdraw creates a withdrawal request to reclaim a locked registration note.
// Used when the auctioneer fails to execute the auction (dishonest auctioneer scenario).
func (n *Node) Withdraw() (*Withdrawal, error) {
	if n.role != RoleParticipant {
		return nil, fmt.Errorf("only participants can withdraw")
	}
	if n.CurrentPhase != PhaseWithdrawal {
		return nil, fmt.Errorf("not in withdrawal phase")
	}
	if n.registrationNote == nil {
		return nil, fmt.Errorf("no registration note to withdraw (did you register?)")
	}
	if n.skIn == nil || n.skOut == nil {
		return nil, fmt.Errorf("missing ephemeral keys (did you register?)")
	}

	// Get auctioneer's DH key from ledger
	auctioneerID := n.ledger.GetAuctioneerID()
	if auctioneerID == "" {
		return nil, fmt.Errorf("no auctioneer registered in ledger")
	}

	auctioneerDHKey, err := n.ledger.GetNodeDHKey(auctioneerID)
	if err != nil {
		return nil, fmt.Errorf("failed to get auctioneer key: %w", err)
	}

	// Get CAux from ledger (public data stored during registration)
	cAux, exists := n.ledger.GetAuxData(n.registrationNote.Cm)
	if !exists {
		return nil, fmt.Errorf("registration data not found in ledger (CAux missing)")
	}

	// Step 1: Create withdrawal transaction (registrationNote → outputNote)
	merkleRoot := n.ledger.CmListTemp.GetRoot()
	merklePath, merkleIndices, err := n.ledger.CmListTemp.GetMembershipProof(n.ledger.CmListTemp.FindCommitmentIndex(n.registrationNote.Cm))
	if err != nil {
		return nil, fmt.Errorf("failed to get Merkle proof: %w", err)
	}

	// Use participant's own DH key as receiver (withdrawing to self)
	withdrawalTx, err := n.createTransaction(
		n.registrationNote,                  // Old note (registration)
		NewFieldElement48FromBigInt(n.skIn), // Registration secret key
		n.pkOut,                             // New owner (output note)
		n.registrationNote.Coins,            // Same coins
		n.registrationNote.Energy,           // Same energy
		merkleRoot,                          // CmListTemp root
		merklePath,
		merkleIndices,
		n.dhPublicKey, // Receiver is self (participant)
	)
	if err != nil {
		return nil, fmt.Errorf("withdrawal transaction creation failed: %w", err)
	}

	// Step 2: Compute shared secret for CAux verification
	sharedSecret := ComputeDHSharedSecret(n.dhPrivateKey, auctioneerDHKey)

	// Step 3: Decrypt CAux to get order plaintext (needed for withdrawal proof)
	plaintext := DecryptRegistrationData(cAux, sharedSecret)
	price := plaintext[2]
	role := plaintext[5].Int64()
	quantity := plaintext[6]

	// Step 4: Generate withdrawal proof
	withdrawalProof, err := n.generateWithdrawalProof(cAux, price, role, quantity, sharedSecret, auctioneerDHKey)
	if err != nil {
		return nil, fmt.Errorf("withdrawal proof generation failed: %w", err)
	}

	// Step 5: Create withdrawal package
	withdrawal := &Withdrawal{
		Tx:              withdrawalTx,
		RegCm:           n.registrationNote.Cm,
		PkOut:           n.pkOut,
		WithdrawalProof: withdrawalProof,
		DHPublicKey:     n.dhPublicKey,
	}

	return withdrawal, nil
}

// ReceiveAuctionResult stores the auction result for this participant.
// Called after auction execution to inform participant of their final balances.
func (n *Node) ReceiveAuctionResult(participantID int, result *AuctionResult) error {
	if n.role != RoleParticipant {
		return fmt.Errorf("only participants can receive results")
	}

	// Find our output
	var myOutput *ParticipantOutput
	for i := range result.Outputs {
		if result.Outputs[i].ParticipantID == participantID {
			myOutput = &result.Outputs[i]
			break
		}
	}

	if myOutput == nil {
		return fmt.Errorf("no output found for participant %d", participantID)
	}

	fmt.Printf("[%s] Auction result: coins=%s, energy=%s\n",
		n.Id, myOutput.FinalCoins.String(), myOutput.FinalEnergy.String())

	return nil
}

// ScanForOutputNote scans the ledger for the output note from the auction.
// Uses skOut to identify notes owned by pkOut.
func (n *Node) ScanForOutputNote() (*UnspentNote, error) {
	if n.role != RoleParticipant {
		return nil, fmt.Errorf("only participants can scan for output notes")
	}

	if n.pkOut == (FieldElement48{}) {
		return nil, fmt.Errorf("no pkOut set - did participant register?")
	}

	// Scan all transactions looking for notes owned by pkOut
	for _, tx := range n.ledger.TxList {
		// Skip our own sent transactions
		if tx.SenderID == n.Id {
			continue
		}

		// Try to decrypt with auctioneer's DH key
		auctioneerDHKey, err := n.ledger.GetNodeDHKey(n.ledger.GetAuctioneerID())
		if err != nil {
			continue
		}

		sharedSecret := ComputeDHSharedSecret(n.dhPrivateKey, auctioneerDHKey)
		note, err := DecryptCircuitCiphertextFromSender(tx.CNew, sharedSecret)
		if err != nil {
			continue
		}

		// Check if this note is owned by pkOut
		if note.Owner.Equal(n.pkOut) {
			// Check if already spent
			serialNumber := ComputeSerialNumber(NewFieldElement48FromBigInt(n.skOut), note.Rho)
			if n.ledger.HasSerialNumber(serialNumber) {
				continue
			}

			return &UnspentNote{
				Note:         note,
				SecretKey:    NewFieldElement48FromBigInt(n.skOut),
				CommitmentCm: tx.CmNew,
				SenderID:     tx.SenderID,
			}, nil
		}
	}

	return nil, fmt.Errorf("no unspent output note found for pkOut")
}

// UpdateInternalBalance syncs the node's internal balance with all unspent notes.
func (n *Node) UpdateInternalBalance() error {
	totalCoins, totalEnergy, err := n.GetBalance()
	if err != nil {
		return fmt.Errorf("failed to get balance: %w", err)
	}

	n.coins = totalCoins
	n.energy = totalEnergy

	fmt.Printf("[%s] Updated balance: coins=%s, energy=%s\n",
		n.Id, n.coins.String(), n.energy.String())

	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Auctioneer Methods
// ═══════════════════════════════════════════════════════════════════════════

// AcceptRegistration stores a registration from a participant.
// Verifies proofs and stores auxiliary data in ledger.
func (n *Node) AcceptRegistration(reg *Registration) error {
	if n.role != RoleAuctioneer {
		return fmt.Errorf("only auctioneer can accept Registrations")
	}
	if n.CurrentPhase != PhaseRegistration {
		return fmt.Errorf("not in registration phase")
	}

	// Verify both proofs before committing to ledger

	// 1. Verify registration proof
	if n.circuits != nil && n.circuits.RegistrationVK != nil {
		if err := n.verifyRegistrationProof(reg); err != nil {
			return fmt.Errorf("registration proof verification failed: %w", err)
		}
	}

	// 2. Submit transaction to TEMPORARY ledger (this verifies transaction proof)
	if err := n.ledger.SubmitTransactionToTemp(reg.Tx); err != nil {
		return fmt.Errorf("failed to submit registration transaction: %w", err)
	}

	// 3. Store auxiliary data (CAux) indexed by CmNew (registration note commitment)
	n.ledger.StoreAuxData(reg.Tx.CmNew, reg.Ciphertext)

	// Store registration
	n.Registrations = append(n.Registrations, reg)
	n.participantDHPublics = append(n.participantDHPublics, reg.DHPublicKey)

	return nil
}

// ExecuteAuction runs the double auction and generates proofs (Algorithm 3).
// Implements complete RISC Zero → Circom → gnark proof pipeline.
// Roles are extracted from encrypted Registrations; the roles parameter is kept for compatibility.
func (n *Node) ExecuteAuction(roles map[int]OrderType) (*AuctionResult, error) {
	if n.role != RoleAuctioneer {
		return nil, fmt.Errorf("only auctioneer can execute auction")
	}
	if n.CurrentPhase != PhaseExchange {
		return nil, fmt.Errorf("not in exchange phase")
	}
	if len(n.Registrations) == 0 {
		return nil, fmt.Errorf("no Registrations to process")
	}

	// Step 1: Decrypt all Registrations
	decryptedOrders := make([]DecryptedOrder, len(n.Registrations))
	for i, reg := range n.Registrations {
		sharedSecret := ComputeDHSharedSecret(n.dhPrivateKey, reg.DHPublicKey)
		plaintext := DecryptRegistrationData(reg.Ciphertext, sharedSecret)

		decryptedOrders[i] = DecryptedOrder{
			ParticipantID: i,
			PkOut:         plaintext[0],
			SkIn:          plaintext[1],
			Price:         plaintext[2],
			Coins:         plaintext[3],
			Energy:        plaintext[4],
			Role:          OrderType(plaintext[5].Int64()),
			Quantity:      plaintext[6],
		}
	}

	// Step 1b: Run Go auction to compute authoritative outputs
	// Build roles map from decrypted orders
	roleMap := make(map[int]OrderType)
	for i, order := range decryptedOrders {
		roleMap[i] = order.Role
	}

	goOutputs, err := n.runUniformClearingAuction(decryptedOrders, roleMap)
	if err != nil {
		return nil, fmt.Errorf("failed to run Go auction: %w", err)
	}

	// Step 2: Build scenario file for RISC Zero
	scenarioPath, err := n.buildAuctionScenario(decryptedOrders)
	if err != nil {
		return nil, fmt.Errorf("failed to build auction scenario: %w", err)
	}

	// Step 3: Generate RISC Zero proof (STARK → Circom → Groth16)
	fmt.Println("Generating RISC Zero proof...")
	// Second parameter is optional Config override (nil = use default paths)
	proofData, err := risc0_go.GenerateAuctionProof(scenarioPath, nil)
	if err != nil {
		return nil, fmt.Errorf("RISC Zero proof generation failed: %w", err)
	}

	// Step 4: Build exchange circuit witness
	exchangeWitness, err := n.buildExchangeWitness(decryptedOrders, goOutputs, proofData)
	if err != nil {
		return nil, fmt.Errorf("failed to build exchange witness: %w", err)
	}

	// Step 5: Generate exchange proof
	exchangeProof, err := n.generateExchangeProof(exchangeWitness)
	if err != nil {
		return nil, fmt.Errorf("exchange proof generation failed: %w", err)
	}

	// Step 5b: Extract public RegSn and OutCm, and private OutRho/OutRand from exchange witness
	// RegSn and OutCm are PUBLIC outputs that the proof commits to
	// OutRho and OutRand are PRIVATE but needed for building encrypted output notes
	provenRegSn := make([]FieldElement48, len(decryptedOrders))
	provenOutCm := make([]FieldElement48, len(decryptedOrders))
	provenOutRho := make([]FieldElement48, len(decryptedOrders))
	provenOutRand := make([]FieldElement48, len(decryptedOrders))

	for i := 0; i < len(decryptedOrders); i++ {
		// Convert RegSn from witness string to FieldElement48
		regSnBigInt := new(big.Int)
		regSnBigInt.SetString(exchangeWitness.RegSn[i].(string), 10)
		provenRegSn[i] = NewFieldElement48FromBigInt(regSnBigInt)

		// Convert OutCm from witness string to FieldElement48
		outCmBigInt := new(big.Int)
		outCmBigInt.SetString(exchangeWitness.OutCm[i].(string), 10)
		provenOutCm[i] = NewFieldElement48FromBigInt(outCmBigInt)

		// Convert OutRho from witness string to FieldElement48
		outRhoBigInt := new(big.Int)
		outRhoBigInt.SetString(exchangeWitness.OutRho[i].(string), 10)
		provenOutRho[i] = NewFieldElement48FromBigInt(outRhoBigInt)

		// Convert OutRand from witness string to FieldElement48
		outRandBigInt := new(big.Int)
		outRandBigInt.SetString(exchangeWitness.OutRand[i].(string), 10)
		provenOutRand[i] = NewFieldElement48FromBigInt(outRandBigInt)
	}

	// Step 6: Create batched output transactions
	if err := n.createBatchedOutputTransactions(decryptedOrders, goOutputs, proofData.Journal, provenRegSn, provenOutCm, provenOutRho, provenOutRand); err != nil {
		return nil, fmt.Errorf("batched output transaction creation failed: %w", err)
	}

	// Step 7: Finalize auction (commit temporary state)
	if err := n.ledger.FinalizeAuction(); err != nil {
		return nil, fmt.Errorf("finalization failed: %w", err)
	}

	// Step 8: Build result
	outputs := make([]ParticipantOutput, int(len(proofData.Journal.OutCoin)))
	for i := 0; i < len(proofData.Journal.OutCoin); i++ {
		outputs[i] = ParticipantOutput{
			ParticipantID: i,
			FinalCoins:    big.NewInt(int64(proofData.Journal.OutCoin[i])),
			FinalEnergy:   big.NewInt(int64(proofData.Journal.OutEnergy[i])),
		}
	}

	result := &AuctionResult{
		Outputs: outputs,
		Proof:   exchangeProof,
	}

	return result, nil
}

// buildAuctionScenario creates a RISC Zero scenario file from decrypted orders.
// Format matches scenarios/auction_N10.json schema.
func (n *Node) buildAuctionScenario(orders []DecryptedOrder) (string, error) {
	// Build participants array
	participants := make([]ParticipantScenario, len(orders))
	for i, order := range orders {
		participants[i] = ParticipantScenario{
			ID:       i,
			Role:     int(order.Role),
			Price:    order.Price.Int64(),
			Quantity: order.Quantity.Int64(),
			InCoin:   order.Coins.Int64(),
			InEnergy: order.Energy.Int64(),
		}
	}

	scenario := ScenarioConfig{
		ScenarioName:    fmt.Sprintf("Auction Round %d", len(n.Registrations)),
		Description:     fmt.Sprintf("%d participant double auction", len(orders)),
		NumParticipants: len(orders),
		Participants:    participants,
	}

	// Save to file - ensure scenarios directory exists
	scenariosDir := "scenarios"
	if err := os.MkdirAll(scenariosDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create scenarios directory: %w", err)
	}

	scenarioPath := filepath.Join(scenariosDir, fmt.Sprintf("generated_N%d.json", len(orders)))
	data, err := json.MarshalIndent(scenario, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal scenario: %w", err)
	}

	if err := os.WriteFile(scenarioPath, data, 0644); err != nil {
		return "", fmt.Errorf("failed to write scenario file: %w", err)
	}

	return scenarioPath, nil
}

// buildExchangeWitness creates witness for the ExchangeCircuit from RISC Zero proof data.
func (n *Node) buildExchangeWitness(orders []DecryptedOrder, goOutputs []DecryptedOrder, proofData *risc0_go.RISC0ProofData) (*ExchangeCircuit, error) {
	numParticipants := len(orders)

	witness := NewExchangeCircuit(numParticipants)

	// Get BLS12-377 generator for DH verification
	var g1Jac, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Jac)

	type IndexedOrder struct {
		OriginalIndex int
		Order         DecryptedOrder
	}

	var buyers, sellers []IndexedOrder
	for i, order := range orders {
		indexed := IndexedOrder{OriginalIndex: i, Order: order}
		if order.Role == OrderBuy {
			buyers = append(buyers, indexed)
		} else {
			sellers = append(sellers, indexed)
		}
	}

	// Sort buyers DESC by price (with ID as tiebreaker)
	sort.Slice(buyers, func(i, j int) bool {
		if buyers[i].Order.Price.Cmp(buyers[j].Order.Price) != 0 {
			return buyers[i].Order.Price.Cmp(buyers[j].Order.Price) > 0
		}
		return buyers[i].Order.ParticipantID < buyers[j].Order.ParticipantID
	})

	// Sort sellers ASC by price (with ID as tiebreaker)
	sort.Slice(sellers, func(i, j int) bool {
		if sellers[i].Order.Price.Cmp(sellers[j].Order.Price) != 0 {
			return sellers[i].Order.Price.Cmp(sellers[j].Order.Price) < 0
		}
		return sellers[i].Order.ParticipantID < sellers[j].Order.ParticipantID
	})

	// Build circuit order: buyers first, then sellers (matching RISC Zero)
	sortedIndices := make([]int, numParticipants)
	circuitIdx := 0
	for _, buyer := range buyers {
		sortedIndices[circuitIdx] = buyer.OriginalIndex
		circuitIdx++
	}
	for _, seller := range sellers {
		sortedIndices[circuitIdx] = seller.OriginalIndex
		circuitIdx++
	}

	// ═════════════════════════════════════════════════════════════════════════
	// Populate witness for each participant IN CIRCUIT ORDER
	// ═════════════════════════════════════════════════════════════════════════

	for circuitIdx := 0; circuitIdx < numParticipants; circuitIdx++ {
		// Get the original registration index for this circuit position
		origIdx := sortedIndices[circuitIdx]

		// Validate journal array bounds (use circuitIdx for journal, origIdx for orders/Registrations)
		if circuitIdx >= len(proofData.Journal.InCoin) || circuitIdx >= len(proofData.Journal.InEnergy) ||
			circuitIdx >= len(proofData.Journal.OutCoin) || circuitIdx >= len(proofData.Journal.OutEnergy) {
			return nil, fmt.Errorf("journal array size mismatch at circuit position %d: expected %d participants", circuitIdx, numParticipants)
		}

		witness.InCoin[circuitIdx] = orders[origIdx].Coins.String()
		witness.InEnergy[circuitIdx] = orders[origIdx].Energy.String()

		witness.OutCoin[circuitIdx] = goOutputs[origIdx].Coins.String()
		witness.OutEnergy[circuitIdx] = goOutputs[origIdx].Energy.String()

		for j := 0; j < 7; j++ {
			witness.CAux[circuitIdx][j] = n.Registrations[origIdx].Ciphertext[j].String()
		}

		// ─────────────────────────────────────────────────────────────────
		// Registration Note Components (PRIVATE - from decrypted CNew)
		// ─────────────────────────────────────────────────────────────────
		// Decrypt registration note from transaction to get full note data - use ORIGINAL index
		sharedSecret := ComputeDHSharedSecret(n.dhPrivateKey, n.Registrations[origIdx].DHPublicKey)
		decryptedRegNote, err := DecryptCircuitCiphertextFromSender(n.Registrations[origIdx].Tx.CNew, sharedSecret)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt registration note %d: %w", origIdx, err)
		}

		// Registration note commitment (matches Tx.CmNew)
		witness.RegCm[circuitIdx] = n.Registrations[origIdx].Tx.CmNew.ToBigInt().String()

		// Registration note owner (ephemeral key pkIn)
		witness.RegPk[circuitIdx] = decryptedRegNote.Owner.ToBigInt().String()

		// Registration note secret key (from CAux decryption)
		skIn := NewFieldElement48FromBigInt(orders[origIdx].SkIn)
		witness.RegSk[circuitIdx] = skIn.ToBigInt().String()

		// Registration note rho and rand
		witness.RegRho[circuitIdx] = decryptedRegNote.Rho.ToBigInt().String()
		witness.RegRand[circuitIdx] = decryptedRegNote.Rand.ToBigInt().String()

		// Registration serial number (computed from skIn + rho)
		regSerialNumber := ComputeSerialNumber(skIn, decryptedRegNote.Rho)
		witness.RegSn[circuitIdx] = regSerialNumber.ToBigInt().String()

		// ─────────────────────────────────────────────────────────────────
		// Output Note Components (PRIVATE - generated by auctioneer)
		// ─────────────────────────────────────────────────────────────────
		outCoins := goOutputs[origIdx].Coins
		outEnergy := goOutputs[origIdx].Energy
		pkOut := NewFieldElement48FromBigInt(orders[origIdx].PkOut)

		// Compute output note rho: rhoOut = H(0 || RegSn)
		h := mimcNative.NewMiMC()
		var zeroElem bw6761fr.Element
		zeroElem.SetUint64(0)
		h.Write(zeroElem.Marshal())
		h.Write(regSerialNumber[:])
		rhoOutHash := h.Sum(nil)
		rhoOut := NewFieldElement48FromBytes(rhoOutHash)

		// Generate randomness for output note
		randOut := NewFieldElement48Random()

		// Compute output note commitment
		cmOut := ComputeNoteCommitment(outCoins, outEnergy, pkOut, rhoOut, randOut)

		// Compute output serial number
		skOut := NewFieldElement48FromBigInt(orders[origIdx].PkOut)
		outSerialNumber := ComputeSerialNumber(skOut, rhoOut)

		witness.OutCm[circuitIdx] = cmOut.ToBigInt().String()
		witness.OutSn[circuitIdx] = outSerialNumber.ToBigInt().String()
		witness.OutPk[circuitIdx] = pkOut.ToBigInt().String()
		witness.OutRho[circuitIdx] = rhoOut.ToBigInt().String()
		witness.OutRand[circuitIdx] = randOut.ToBigInt().String()

		participantDHKey := n.Registrations[origIdx].DHPublicKey

		witness.R[circuitIdx] = n.dhPrivateKey.String()
		witness.G[circuitIdx] = ToGnarkG1(g)
		witness.G_b[circuitIdx] = ToGnarkG1(*participantDHKey)
		witness.G_r[circuitIdx] = ToGnarkG1(*n.dhPublicKey)

		// Compute EncKey = G_b^R (shared secret)
		encKey := ComputeDHSharedSecret(n.dhPrivateKey, participantDHKey)
		witness.EncKey[circuitIdx] = ToGnarkG1(*encKey)
	}

	witness.PrePC = proofData.Receipt.PrePC
	witness.PostPC = proofData.Receipt.PostPC
	witness.SysExit = proofData.Receipt.SysExit
	witness.UserExit = proofData.Receipt.UserExit

	// Pre/Post Merkle roots (32 bytes each)
	for i := 0; i < 32; i++ {
		witness.PreMerkleRoot[i] = proofData.Receipt.PreMerkleRoot[i]
		witness.PostMerkleRoot[i] = proofData.Receipt.PostMerkleRoot[i]
	}

	witness.RISC0Proof = proofData.Proof
	witness.RISC0VerifyingKey = proofData.VerifyingKey
	witness.RISC0PublicInputs = proofData.PublicInputs
	// PublicInputs.Public contains [control_id_low, control_id_high, c0, c1, control_root]
	// This is used in bindRISC0PublicInputs to verify the claim digest matches

	return witness, nil
}

// generateExchangeProof generates the exchange circuit proof.
func (n *Node) generateExchangeProof(witness *ExchangeCircuit) ([]byte, error) {
	w, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("witness creation failed: %w", err)
	}

	proveStart := time.Now()
	proof, err := groth16.Prove(n.circuits.ExchangeCCS, n.circuits.ExchangePK, w)
	proveTime := time.Since(proveStart)
	if err != nil {
		return nil, fmt.Errorf("proof generation failed: %w", err)
	}

	var proofBuf bytes.Buffer
	proof.WriteTo(&proofBuf)
	proofSize := proofBuf.Len()

	// Record proving time
	if n.BenchmarkCollector != nil {
		n.BenchmarkCollector.RecordProving("exchange", proveTime, proofSize)
	}

	return proofBuf.Bytes(), nil
}

// createBatchedOutputTransactions creates a single batched proof for all N output transactions.
func (n *Node) createBatchedOutputTransactions(orders []DecryptedOrder, goOutputs []DecryptedOrder, _ *risc0_go.PublicJournal, provenRegSn, provenOutCm, provenOutRho, provenOutRand []FieldElement48) error {
	numParticipants := len(orders)

	// Get Merkle root
	merkleRoot := n.ledger.CmListTemp.GetRoot()

	// Build batched witness for all N transactions
	witness := NewBatchedTransactionCircuit(numParticipants)
	witness.MerkleRoot = merkleRoot.ToBigInt().String()

	// Collect all transaction data
	newCommitments := make([]FieldElement48, numParticipants)
	newSerialNumbers := make([]FieldElement48, numParticipants)
	newEncryptedNotes := make([][6]*big.Int, numParticipants)

	// Get generator for DH verification
	var g1Jac, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Jac)

	type IndexedOrder struct {
		OriginalIndex int
		Order         DecryptedOrder
	}

	var buyers, sellers []IndexedOrder
	for i, order := range orders {
		indexed := IndexedOrder{OriginalIndex: i, Order: order}
		if order.Role == OrderBuy {
			buyers = append(buyers, indexed)
		} else {
			sellers = append(sellers, indexed)
		}
	}

	// Sort buyers DESC by price (with ID as tiebreaker)
	sort.Slice(buyers, func(i, j int) bool {
		if buyers[i].Order.Price.Cmp(buyers[j].Order.Price) != 0 {
			return buyers[i].Order.Price.Cmp(buyers[j].Order.Price) > 0
		}
		return buyers[i].Order.ParticipantID < buyers[j].Order.ParticipantID
	})

	// Sort sellers ASC by price (with ID as tiebreaker)
	sort.Slice(sellers, func(i, j int) bool {
		if sellers[i].Order.Price.Cmp(sellers[j].Order.Price) != 0 {
			return sellers[i].Order.Price.Cmp(sellers[j].Order.Price) < 0
		}
		return sellers[i].Order.ParticipantID < sellers[j].Order.ParticipantID
	})

	// Build circuit order: buyers first, then sellers (matching RISC Zero)
	sortedIndices := make([]int, numParticipants)
	circuitIdx := 0
	for _, buyer := range buyers {
		sortedIndices[circuitIdx] = buyer.OriginalIndex
		circuitIdx++
	}
	for _, seller := range sellers {
		sortedIndices[circuitIdx] = seller.OriginalIndex
		circuitIdx++
	}

	for circuitIdx := 0; circuitIdx < numParticipants; circuitIdx++ {
		// Get the original registration index for this circuit position
		origIdx := sortedIndices[circuitIdx]

		// Get output balances from Go auction
		outCoins := goOutputs[origIdx].Coins
		outEnergy := goOutputs[origIdx].Energy

		// Get registration note commitment (in CmListTemp)
		regNoteCm := n.Registrations[origIdx].Tx.CmNew

		// Find index in CmListTemp
		regNoteIndex := n.ledger.CmListTemp.FindCommitmentIndex(regNoteCm)
		if regNoteIndex < 0 {
			return fmt.Errorf("registration note %d not found in CmListTemp", origIdx)
		}

		// Get Merkle proof
		merklePath, merkleIndices, err := n.ledger.CmListTemp.GetMembershipProof(regNoteIndex)
		if err != nil {
			return fmt.Errorf("failed to get Merkle proof for participant %d: %w", origIdx, err)
		}

		// Decrypt registration note to get full note data
		sharedSecret := ComputeDHSharedSecret(n.dhPrivateKey, n.Registrations[origIdx].DHPublicKey)
		decryptedRegNote, err := DecryptCircuitCiphertextFromSender(n.Registrations[origIdx].Tx.CNew, sharedSecret)
		if err != nil {
			return fmt.Errorf("failed to decrypt registration note %d: %w", origIdx, err)
		}

		// Convert order data
		pkOut := NewFieldElement48FromBigInt(orders[origIdx].PkOut)
		skIn := NewFieldElement48FromBigInt(orders[origIdx].SkIn) // Needed for SkOld in batched witness
		participantDHKey := n.Registrations[origIdx].DHPublicKey

		serialNumber := provenRegSn[circuitIdx]
		cmNew := provenOutCm[circuitIdx]
		rhoNew := provenOutRho[circuitIdx]
		randNew := provenOutRand[circuitIdx]

		newSerialNumbers[origIdx] = serialNumber // Store by ORIGINAL index for ledger
		newCommitments[origIdx] = cmNew          // Store by ORIGINAL index for ledger

		// Compute DH shared secret for encryption
		encKey := ComputeDHSharedSecret(n.dhPrivateKey, participantDHKey)

		// Build circuit encryption
		cNew := BuildCircuitEncryption(*encKey, pkOut, outCoins, outEnergy, rhoNew, randNew, cmNew)
		newEncryptedNotes[origIdx] = cNew // Store by ORIGINAL index for ledger

		// Fill witness for transaction in CIRCUIT ORDER
		witness.OldCoin[circuitIdx] = decryptedRegNote.Coins.String()
		witness.OldEnergy[circuitIdx] = decryptedRegNote.Energy.String()
		witness.CmOld[circuitIdx] = decryptedRegNote.Cm.ToBigInt().String()
		witness.SnOld[circuitIdx] = serialNumber.ToBigInt().String()
		witness.PkOld[circuitIdx] = decryptedRegNote.Owner.ToBigInt().String()
		witness.NewCoin[circuitIdx] = outCoins.String()
		witness.NewEnergy[circuitIdx] = outEnergy.String()
		witness.CmNew[circuitIdx] = cmNew.ToBigInt().String()

		// Set CNew encryption
		for j := 0; j < 6; j++ {
			witness.CNew[circuitIdx][j] = cNew[j].String()
		}

		// Set DH points
		witness.G[circuitIdx] = ToGnarkG1(g)
		witness.G_b[circuitIdx] = ToGnarkG1(*participantDHKey)
		witness.G_r[circuitIdx] = ToGnarkG1(*n.dhPublicKey)

		// Private inputs
		witness.SkOld[circuitIdx] = skIn.ToBigInt().String()
		witness.RhoOld[circuitIdx] = decryptedRegNote.Rho.ToBigInt().String()
		witness.RandOld[circuitIdx] = decryptedRegNote.Rand.ToBigInt().String()
		witness.PkNew[circuitIdx] = pkOut.ToBigInt().String()
		witness.RhoNew[circuitIdx] = rhoNew.ToBigInt().String()
		witness.RandNew[circuitIdx] = randNew.ToBigInt().String()
		witness.R[circuitIdx] = n.dhPrivateKey.String()
		witness.EncKey[circuitIdx] = ToGnarkG1(*encKey)

		// Merkle proof
		for j := 0; j < MerkleDepth; j++ {
			witness.MerklePath[circuitIdx][j] = merklePath[j].ToBigInt().String()
			witness.MerkleIndices[circuitIdx][j] = fmt.Sprintf("%d", merkleIndices[j])
		}
	}

	w, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField())
	if err != nil {
		return fmt.Errorf("batched witness creation failed: %w", err)
	}

	proveStart := time.Now()
	proof, err := groth16.Prove(n.circuits.BatchedTxCCS, n.circuits.BatchedTxPK, w)
	proveTime := time.Since(proveStart)
	if err != nil {
		return fmt.Errorf("batched proof generation failed: %w", err)
	}

	// Verify the batched proof before submitting
	publicWitness, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return fmt.Errorf("batched public witness creation failed: %w", err)
	}

	verifyStart := time.Now()
	if err := groth16.Verify(proof, n.circuits.BatchedTxVK, publicWitness); err != nil {
		return fmt.Errorf("batched proof verification failed: %w", err)
	}
	verifyTime := time.Since(verifyStart)

	fmt.Println("✓ Batched transaction proof generated and verified")

	// Record proving and verification time
	var proofBuf bytes.Buffer
	proof.WriteTo(&proofBuf)
	proofSize := proofBuf.Len()
	if n.BenchmarkCollector != nil {
		n.BenchmarkCollector.RecordProving("batched_tx", proveTime, proofSize)
		n.BenchmarkCollector.RecordVerification("batched_tx", verifyTime)
	}

	// Submit ALL transactions atomically to ledger
	// Add serial numbers to TEMP list (marks registration notes as spent)
	for i := 0; i < numParticipants; i++ {
		if err := n.ledger.AddSerialNumberTemp(newSerialNumbers[i]); err != nil {
			return fmt.Errorf("failed to add output SN %d: %w", i, err)
		}
	}

	// Add commitments to PERMANENT list (final output notes)
	for i := 0; i < numParticipants; i++ {
		if err := n.ledger.AddCommitment(newCommitments[i]); err != nil {
			return fmt.Errorf("failed to add output commitment %d: %w", i, err)
		}
	}

	// Store batched transaction data in ledger for audit trail
	proofBytes := proofBuf.Bytes()

	for i := 0; i < numParticipants; i++ {
		// Create individual transaction record for audit purposes
		tx := &Transaction{
			SenderID:   n.Id,
			SnOld:      newSerialNumbers[i],
			CmNew:      newCommitments[i],
			CNew:       newEncryptedNotes[i],
			MerkleRoot: merkleRoot,
			G_b:        n.Registrations[i].DHPublicKey,
			G_r:        n.dhPublicKey,
			Proof:      proofBytes, // All share the same batched proof
		}

		if err := n.ledger.AddTransactionTemp(tx); err != nil {
			return fmt.Errorf("failed to add output transaction %d to audit trail: %w", i, err)
		}
	}

	fmt.Printf("✓ Created %d output transactions in single batched proof\n", numParticipants)

	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Transaction Creation (Algorithm 1)
// ═══════════════════════════════════════════════════════════════════════════

// Transaction represents a complete transaction broadcast to the network.
type Transaction struct {
	SenderID   string             // Sender's node ID (for DH key lookup)
	SnOld      FieldElement48     // Serial number (marks old note as spent)
	CmNew      FieldElement48     // New note commitment (added to Merkle tree)
	CNew       [6]*big.Int        // Encrypted new note data
	MerkleRoot FieldElement48     // Merkle root at time of transaction (public input)
	G_b        *bls12377.G1Affine // Receiver's DH public key (public input)
	G_r        *bls12377.G1Affine // Sender's DH public key (public input)
	Proof      []byte             // ZK proof
}

// createTransaction creates a confidential transaction (Algorithm 1).
func (n *Node) createTransaction(
	oldNote *Note,
	oldSecretKey FieldElement48,
	newOwner FieldElement48,
	newCoins, newEnergy *big.Int,
	merkleRoot FieldElement48,
	merklePath []FieldElement48,
	merkleIndices []int,
	receiverDHPublicKey *bls12377.G1Affine,
) (*Transaction, error) {
	// Step 1: Validate secret key matches note owner
	expectedOwner := ComputePublicKeyFromSecret(oldSecretKey)
	if !expectedOwner.Equal(oldNote.Owner) {
		return nil, fmt.Errorf("secret key does not match note owner")
	}

	// Step 2: Compute serial number sn = PRF(sk, rho)
	serialNumber := ComputeSerialNumber(oldSecretKey, oldNote.Rho)

	// Step 3: Compute rhoNew = H(0 || sn)
	// Must use field element marshaling to match circuit
	h := mimcNative.NewMiMC()
	var zeroElem bw6761fr.Element
	zeroElem.SetUint64(0)
	h.Write(zeroElem.Marshal())
	h.Write(serialNumber[:]) // serialNumber is FieldElement48
	rhoNewHash := h.Sum(nil)

	// Convert to FieldElement48
	rhoNew := NewFieldElement48FromBytes(rhoNewHash)

	// Step 4: Generate randomness for new note (48 bytes field element)
	randNew := NewFieldElement48Random()

	// Step 5: Compute commitment for new note
	cmNew := ComputeNoteCommitment(newCoins, newEnergy, newOwner, rhoNew, randNew)

	// Validate commitment uniqueness (prevents collision attacks)
	if n.ledger != nil {
		existingIndex := n.ledger.CmList.FindCommitmentIndex(cmNew)
		if existingIndex >= 0 {
			return nil, fmt.Errorf("commitment collision detected (extremely unlikely)")
		}
	}

	// Step 7: Compute DH shared secret using permanent keys
	// EncKey = receiverDHPublicKey^(senderDHPrivateKey) = G_b^r
	encKey := ComputeDHSharedSecret(n.dhPrivateKey, receiverDHPublicKey)

	// Step 8: Build circuit encryption values using DH-OTP
	cNew := BuildCircuitEncryption(*encKey, newOwner, newCoins, newEnergy, rhoNew, randNew, cmNew)

	// Step 9: Prepare G, G_r for witness
	var g1Jac, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Jac)

	// Step 10: Build witness and generate proof
	witness := &TransactionCircuit{
		OldCoin:    oldNote.Coins.String(),
		OldEnergy:  oldNote.Energy.String(),
		CmOld:      oldNote.Cm.ToBigInt().String(),
		SnOld:      serialNumber.ToBigInt().String(),
		PkOld:      oldNote.Owner.ToBigInt().String(),
		NewCoin:    newCoins.String(),
		NewEnergy:  newEnergy.String(),
		CmNew:      cmNew.ToBigInt().String(),
		MerkleRoot: merkleRoot.ToBigInt().String(),
		SkOld:      oldSecretKey.ToBigInt().String(),
		RhoOld:     oldNote.Rho.ToBigInt().String(),
		RandOld:    oldNote.Rand.ToBigInt().String(),
		PkNew:      newOwner.ToBigInt().String(),
		RhoNew:     rhoNew.ToBigInt().String(),
		RandNew:    randNew.ToBigInt().String(),
		G:          ToGnarkG1(g),
		G_b:        ToGnarkG1(*receiverDHPublicKey),
		G_r:        ToGnarkG1(*n.dhPublicKey),
		R:          n.dhPrivateKey.String(), // Use native string conversion
		EncKey:     ToGnarkG1(*encKey),
	}

	// Set circuit encryption values
	for i := range 6 {
		witness.CNew[i] = cNew[i].String()
	}

	// Convert Merkle proof
	for i := range MerkleDepth {
		witness.MerklePath[i] = merklePath[i].ToBigInt().String()
		witness.MerkleIndices[i] = fmt.Sprintf("%d", merkleIndices[i])
	}

	// Generate proof
	w, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("witness creation failed: %w", err)
	}

	proveStart := time.Now()
	proof, err := groth16.Prove(n.circuits.TransactionCCS, n.circuits.TransactionPK, w)
	proveTime := time.Since(proveStart)
	if err != nil {
		return nil, fmt.Errorf("proof generation failed: %w", err)
	}

	var proofBuf bytes.Buffer
	proof.WriteTo(&proofBuf)
	proofSize := proofBuf.Len()

	// Record proving time
	if n.BenchmarkCollector != nil {
		n.BenchmarkCollector.RecordProving("transaction", proveTime, proofSize)
	}

	return &Transaction{
		SenderID:   n.Id,
		SnOld:      serialNumber,
		CmNew:      cmNew,
		CNew:       cNew,
		MerkleRoot: merkleRoot,
		G_b:        receiverDHPublicKey,
		G_r:        n.dhPublicKey,
		Proof:      proofBuf.Bytes(),
	}, nil
}

// generateRegistrationProof generates the registration proof (Algorithm 2).
func (n *Node) generateRegistrationProof(inputNote *Note, order Order, ciphertext [7]*big.Int, sharedSecret, auctioneerDHKey *bls12377.G1Affine) ([]byte, error) {
	var g1Gen, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Gen)

	// Recompute the commitment using proper field elements
	cmInRecomputed := ComputeNoteCommitment(
		inputNote.Coins,
		inputNote.Energy,
		n.pkIn, // FieldElement48
		inputNote.Rho,
		inputNote.Rand,
	)

	// Build witness
	witness := &RegistrationCircuit{
		// Public inputs
		CmIn: cmInRecomputed.ToBigInt().String(),
		G:    ToGnarkG1(g),
		G_b:  ToGnarkG1(*auctioneerDHKey),
		G_r:  ToGnarkG1(*n.dhPublicKey),

		// Private inputs
		InCoin:   inputNote.Coins.String(),
		InEnergy: inputNote.Energy.String(),
		RhoIn:    inputNote.Rho.ToBigInt().String(),
		RandIn:   inputNote.Rand.ToBigInt().String(),
		PkIn:     n.pkIn.ToBigInt().String(),
		PkOut:    n.pkOut.ToBigInt().String(),
		SkIn:     n.skIn.String(),
		Bid:      order.Price.String(),
		Role:     int(order.Type),
		Quantity: order.Quantity.String(),
		EncKey:   ToGnarkG1(*sharedSecret),
		R:        n.dhPrivateKey.String(),
	}

	// Convert ciphertext
	for i := range 7 {
		witness.CAux[i] = ciphertext[i].String()
	}

	// Generate proof
	w, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("witness creation failed: %w", err)
	}

	proveStart := time.Now()
	proof, err := groth16.Prove(n.circuits.RegistrationCCS, n.circuits.RegistrationPK, w)
	proveTime := time.Since(proveStart)
	if err != nil {
		return nil, fmt.Errorf("proof generation failed: %w", err)
	}

	var proofBuf bytes.Buffer
	proof.WriteTo(&proofBuf)
	proofSize := proofBuf.Len()

	// Record proving time
	if n.BenchmarkCollector != nil {
		n.BenchmarkCollector.RecordProving("registration", proveTime, proofSize)
	}

	return proofBuf.Bytes(), nil
}

// verifyRegistrationProof verifies a registration proof (Algorithm 2).
func (n *Node) verifyRegistrationProof(reg *Registration) error {
	var g1Gen, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Gen)

	// Build public witness (only public inputs: CmIn, CAux, DH points)
	assignment := &RegistrationCircuit{
		CmIn: reg.Tx.CmNew.ToBigInt().String(),
		G:    ToGnarkG1(g),
		G_b:  ToGnarkG1(*reg.Tx.G_b),
		G_r:  ToGnarkG1(*reg.Tx.G_r),
	}

	// Set CAux ciphertext (public input)
	for i := 0; i < 7; i++ {
		assignment.CAux[i] = reg.Ciphertext[i].String()
	}

	publicWitness, err := frontend.NewWitness(assignment, ecc.BW6_761.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return fmt.Errorf("failed to build public witness: %w", err)
	}

	// Parse and verify proof
	proof := groth16.NewProof(ecc.BW6_761)
	if _, err := proof.ReadFrom(bytes.NewReader(reg.RegProof)); err != nil {
		return fmt.Errorf("failed to parse proof: %w", err)
	}

	if err := groth16.Verify(proof, n.circuits.RegistrationVK, publicWitness); err != nil {
		return fmt.Errorf("proof verification failed: %w", err)
	}

	return nil
}

// generateWithdrawalProof generates the withdrawal proof.
func (n *Node) generateWithdrawalProof(cAux [7]*big.Int, price *big.Int, role int64, quantity *big.Int, sharedSecret, auctioneerDHKey *bls12377.G1Affine) ([]byte, error) {
	var g1Gen, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Gen)

	// Compute RegSn
	regSn := ComputeSerialNumber(NewFieldElement48FromBigInt(n.skIn), n.registrationNote.Rho)

	// Recompute the registration commitment using proper field elements
	regCmRecomputed := ComputeNoteCommitment(
		n.registrationNote.Coins,
		n.registrationNote.Energy,
		n.pkIn, // FieldElement48
		n.registrationNote.Rho,
		n.registrationNote.Rand,
	)

	// Build witness
	witness := &WithdrawalCircuit{
		// Public inputs
		RegSn: regSn.ToBigInt().String(),
		PkOut: n.pkOut.ToBigInt().String(),
		G:     ToGnarkG1(g),
		G_b:   ToGnarkG1(*auctioneerDHKey),
		G_r:   ToGnarkG1(*n.dhPublicKey),

		// Private inputs - Registration note
		RegCm:    regCmRecomputed.ToBigInt().String(),
		InCoin:   n.registrationNote.Coins.String(),
		InEnergy: n.registrationNote.Energy.String(),
		RhoIn:    n.registrationNote.Rho.ToBigInt().String(),
		RandIn:   n.registrationNote.Rand.ToBigInt().String(),
		PkIn:     n.pkIn.ToBigInt().String(),
		SkIn:     n.skIn.String(),

		// Private inputs - Order plaintext
		Price:    price.String(),
		Role:     int(role),
		Quantity: quantity.String(),

		// Private inputs - Output control
		SkOut: n.skOut.String(),

		// Private inputs - DH
		R:      n.dhPrivateKey.String(),
		EncKey: ToGnarkG1(*sharedSecret),
	}

	// Convert CAux ciphertext
	for i := range 7 {
		witness.CAux[i] = cAux[i].String()
	}

	// Generate proof
	w, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("witness creation failed: %w", err)
	}

	proveStart := time.Now()
	proof, err := groth16.Prove(n.circuits.WithdrawalCCS, n.circuits.WithdrawalPK, w)
	proveTime := time.Since(proveStart)
	if err != nil {
		return nil, fmt.Errorf("proof generation failed: %w", err)
	}

	var proofBuf bytes.Buffer
	proof.WriteTo(&proofBuf)
	proofSize := proofBuf.Len()

	// Record proving time
	if n.BenchmarkCollector != nil {
		n.BenchmarkCollector.RecordProving("withdrawal", proveTime, proofSize)
	}

	return proofBuf.Bytes(), nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Auction Algorithm
// ═══════════════════════════════════════════════════════════════════════════

// DecryptedOrder contains decrypted order information.
type DecryptedOrder struct {
	ParticipantID int
	PkOut         *big.Int
	SkIn          *big.Int
	Price         *big.Int
	Coins         *big.Int
	Energy        *big.Int
	Role          OrderType
	Quantity      *big.Int
}

// runUniformClearingAuction implements uniform-price double auction.
func (n *Node) runUniformClearingAuction(inputs []DecryptedOrder, roles map[int]OrderType) ([]DecryptedOrder, error) {
	outputs := make([]DecryptedOrder, len(inputs))
	copy(outputs, inputs)

	// Split into buyers and sellers
	type IndexedParticipant struct {
		Index int
		Data  DecryptedOrder
	}
	var buyers, sellers []IndexedParticipant
	for i, input := range inputs {
		if roles[i] == OrderBuy {
			buyers = append(buyers, IndexedParticipant{Index: i, Data: input})
		} else {
			sellers = append(sellers, IndexedParticipant{Index: i, Data: input})
		}
	}
	if len(buyers) == 0 || len(sellers) == 0 {
		return outputs, nil
	}

	// Build price set
	priceSet := map[string]*big.Int{}
	for _, b := range buyers {
		if b.Data.Price != nil {
			priceSet[b.Data.Price.String()] = b.Data.Price
		}
	}
	for _, s := range sellers {
		if s.Data.Price != nil {
			priceSet[s.Data.Price.String()] = s.Data.Price
		}
	}
	if len(priceSet) == 0 {
		return outputs, nil
	}

	prices := make([]*big.Int, 0, len(priceSet))
	for _, p := range priceSet {
		prices = append(prices, new(big.Int).Set(p))
	}
	sort.Slice(prices, func(i, j int) bool { return prices[i].Cmp(prices[j]) < 0 })

	// Compute demand and supply at price p
	demandSupplyAt := func(p *big.Int) (int64, int64) {
		var d, s int64
		for _, b := range buyers {
			if b.Data.Price != nil && b.Data.Price.Cmp(p) >= 0 && b.Data.Quantity != nil {
				d += b.Data.Quantity.Int64()
			}
		}
		for _, seller := range sellers {
			if seller.Data.Price != nil && seller.Data.Price.Cmp(p) <= 0 && seller.Data.Quantity != nil {
				s += seller.Data.Quantity.Int64()
			}
		}
		return d, s
	}

	// Find p* = smallest p where S(p) >= D(p)
	var pStar *big.Int
	for _, p := range prices {
		d, s := demandSupplyAt(p)
		if s >= d {
			pStar = new(big.Int).Set(p)
			break
		}
	}
	if pStar == nil {
		return outputs, nil
	}

	// Qualified participants at p*
	qualifiedBuyers := make([]IndexedParticipant, 0)
	for _, b := range buyers {
		if b.Data.Price != nil && b.Data.Price.Cmp(pStar) >= 0 {
			qualifiedBuyers = append(qualifiedBuyers, b)
		}
	}
	qualifiedSellers := make([]IndexedParticipant, 0)
	for _, s := range sellers {
		if s.Data.Price != nil && s.Data.Price.Cmp(pStar) <= 0 {
			qualifiedSellers = append(qualifiedSellers, s)
		}
	}
	if len(qualifiedBuyers) == 0 || len(qualifiedSellers) == 0 {
		return outputs, nil
	}

	// Marginal prices
	sort.Slice(qualifiedBuyers, func(i, j int) bool { return qualifiedBuyers[i].Data.Price.Cmp(qualifiedBuyers[j].Data.Price) > 0 })
	sort.Slice(qualifiedSellers, func(i, j int) bool { return qualifiedSellers[i].Data.Price.Cmp(qualifiedSellers[j].Data.Price) < 0 })
	bMarg := qualifiedBuyers[len(qualifiedBuyers)-1].Data.Price
	aMarg := qualifiedSellers[len(qualifiedSellers)-1].Data.Price
	clearingPrice := new(big.Int).Div(new(big.Int).Add(bMarg, aMarg), big.NewInt(2))
	if clearingPrice.Sign() == 0 {
		return outputs, nil
	}

	// Compute effective demand and supply with caps
	var effDemand, effSupply int64
	buyerCaps := make(map[int]int64)
	sellerCaps := make(map[int]int64)

	for _, b := range qualifiedBuyers {
		qty := int64(0)
		if b.Data.Quantity != nil {
			qty = b.Data.Quantity.Int64()
		}
		coins := new(big.Int)
		if b.Data.Coins != nil {
			coins.Set(b.Data.Coins)
		}
		afford := new(big.Int).Div(coins, clearingPrice).Int64()
		cap := qty
		if afford < cap {
			cap = afford
		}
		if cap < 0 {
			cap = 0
		}
		buyerCaps[b.Index] = cap
		effDemand += cap
	}

	for _, s := range qualifiedSellers {
		qty := int64(0)
		if s.Data.Quantity != nil {
			qty = s.Data.Quantity.Int64()
		}
		energy := int64(0)
		if s.Data.Energy != nil {
			energy = s.Data.Energy.Int64()
		}
		cap := qty
		if energy < cap {
			cap = energy
		}
		if cap < 0 {
			cap = 0
		}
		sellerCaps[s.Index] = cap
		effSupply += cap
	}

	tradedTotal := effDemand
	if effSupply < tradedTotal {
		tradedTotal = effSupply
	}
	if tradedTotal <= 0 {
		return outputs, nil
	}

	// Allocate based on binding constraint
	// Use separate allocations map to track actual allocations
	allocations := make(map[int]int64)

	if effDemand >= effSupply {
		// Supply binding: fill sellers to cap, allocate buyers by price DESC
		// All sellers get their full cap
		for _, s := range qualifiedSellers {
			allocations[s.Index] = sellerCaps[s.Index]
		}

		// Allocate buyers by price DESC until supply runs out
		sort.SliceStable(qualifiedBuyers, func(i, j int) bool {
			if qualifiedBuyers[i].Data.Price.Cmp(qualifiedBuyers[j].Data.Price) != 0 {
				return qualifiedBuyers[i].Data.Price.Cmp(qualifiedBuyers[j].Data.Price) > 0
			}
			return qualifiedBuyers[i].Index < qualifiedBuyers[j].Index
		})
		remaining := tradedTotal
		for _, b := range qualifiedBuyers {
			if remaining == 0 {
				break
			}
			cap := buyerCaps[b.Index]
			take := cap
			if take > remaining {
				take = remaining
			}
			if take > 0 {
				allocations[b.Index] = take
				remaining -= take
			}
		}
	} else {
		// Demand binding: fill buyers to cap, allocate sellers by price ASC
		// All buyers get their full cap
		for _, b := range qualifiedBuyers {
			allocations[b.Index] = buyerCaps[b.Index]
		}

		// Allocate sellers by price ASC until demand runs out
		sort.SliceStable(qualifiedSellers, func(i, j int) bool {
			if qualifiedSellers[i].Data.Price.Cmp(qualifiedSellers[j].Data.Price) != 0 {
				return qualifiedSellers[i].Data.Price.Cmp(qualifiedSellers[j].Data.Price) < 0
			}
			return qualifiedSellers[i].Index < qualifiedSellers[j].Index
		})
		remaining := tradedTotal
		for _, s := range qualifiedSellers {
			if remaining == 0 {
				break
			}
			cap := sellerCaps[s.Index]
			take := cap
			if take > remaining {
				take = remaining
			}
			if take > 0 {
				allocations[s.Index] = take
				remaining -= take
			}
		}
	}

	// Apply balance updates using allocations map (defaults to 0 if not allocated)
	for _, b := range qualifiedBuyers {
		q := allocations[b.Index] // Gets 0 if not in map
		if q <= 0 {
			continue
		}
		idx := b.Index
		cost := new(big.Int).Mul(clearingPrice, big.NewInt(q))

		// Overflow protection: ensure cost is reasonable
		if cost.BitLen() > 256 {
			return outputs, fmt.Errorf("overflow detected in buyer %d cost calculation", idx)
		}

		outputs[idx].Coins = new(big.Int).Sub(outputs[idx].Coins, cost)

		// Check for negative balance
		if outputs[idx].Coins.Sign() < 0 {
			return outputs, fmt.Errorf("negative balance detected for buyer %d", idx)
		}

		outputs[idx].Energy = new(big.Int).Add(outputs[idx].Energy, big.NewInt(q))
	}
	for _, s := range qualifiedSellers {
		q := allocations[s.Index] // Gets 0 if not in map
		if q <= 0 {
			continue
		}
		idx := s.Index
		rev := new(big.Int).Mul(clearingPrice, big.NewInt(q))

		// Overflow protection
		if rev.BitLen() > 256 {
			return outputs, fmt.Errorf("overflow detected in seller %d revenue calculation", idx)
		}

		outputs[idx].Coins = new(big.Int).Add(outputs[idx].Coins, rev)
		outputs[idx].Energy = new(big.Int).Sub(outputs[idx].Energy, big.NewInt(q))

		// Check for negative balance
		if outputs[idx].Energy.Sign() < 0 {
			return outputs, fmt.Errorf("negative balance detected for seller %d", idx)
		}
	}

	return outputs, nil
}

// toGnarkG1 converts native BLS12-377 point to gnark format.
func ToGnarkG1(p bls12377.G1Affine) sw_bls12377.G1Affine {
	return sw_bls12377.G1Affine{
		X: p.X.String(),
		Y: p.Y.String(),
	}
}

// UnspentNote represents a note that can be spent by this node.
type UnspentNote struct {
	Note         *Note          // Decrypted note contents
	SecretKey    FieldElement48 // Secret key to spend this note (derived from owner) - 48 bytes
	CommitmentCm FieldElement48 // Commitment (for Merkle proof lookup) - 48 bytes
	SenderID     string         // Who sent this note (from transaction)
}

// ScanLedger scans the ledger for unspent notes belonging to this node.
// Returns all notes that:
// 1. Can be decrypted with this node's DH private key
// 2. Have an owner public key matching a key controlled by this node
// 3. Have not been spent (serial number not in SnList)
func (n *Node) ScanLedger() ([]*UnspentNote, error) {
	if n.ledger == nil {
		return nil, fmt.Errorf("no ledger attached to node")
	}

	unspentNotes := []*UnspentNote{}

	// Track which serial numbers mark spent notes
	spentSerialNumbers := make(map[FieldElement48]bool)
	for _, sn := range n.ledger.SnList {
		spentSerialNumbers[sn] = true
	}

	// Scan all transactions in the ledger
	for _, tx := range n.ledger.TxList {
		// Skip transactions we sent (we already know about them)
		if tx.SenderID == n.Id {
			continue
		}

		// Get sender's DH public key from ledger
		senderDHKey, err := n.ledger.GetNodeDHKey(tx.SenderID)
		if err != nil {
			// Sender not registered, skip
			continue
		}

		// Try to decrypt the transaction with our DH key
		sharedSecret := ComputeDHSharedSecret(n.dhPrivateKey, senderDHKey)
		note, err := DecryptCircuitCiphertextFromSender(tx.CNew, sharedSecret)
		if err != nil {
			// Decryption failed, not for us
			continue
		}

		// Check if this note's owner matches our base note owner
		if !note.Owner.Equal(n.BaseNote.Owner) {
			// Not owned by us, skip silently
			continue
		}

		// Check if this note has been spent
		serialNumber := ComputeSerialNumber(n.baseNoteKey, note.Rho)
		if spentSerialNumbers[serialNumber] {
			// Already spent
			continue
		}

		// Verify the commitment matches
		if !note.Cm.Equal(tx.CmNew) {
			return nil, fmt.Errorf("commitment mismatch for tx from %s: expected %x, got %x",
				tx.SenderID, tx.CmNew[:8], note.Cm[:8])
		}

		unspentNotes = append(unspentNotes, &UnspentNote{
			Note:         note,
			SecretKey:    n.baseNoteKey,
			CommitmentCm: tx.CmNew,
			SenderID:     tx.SenderID,
		})
	}

	return unspentNotes, nil
}

// GetUnspentNotes returns all unspent notes for this node, including the base note if unspent.
func (n *Node) GetUnspentNotes() ([]*UnspentNote, error) {
	unspentNotes := []*UnspentNote{}

	// Check if base note is unspent
	if n.BaseNote != nil {
		serialNumber := ComputeSerialNumber(n.baseNoteKey, n.BaseNote.Rho)
		isSpent := false
		for _, sn := range n.ledger.SnList {
			if sn.Equal(serialNumber) {
				isSpent = true
				break
			}
		}

		if !isSpent {
			unspentNotes = append(unspentNotes, &UnspentNote{
				Note:         n.BaseNote,
				SecretKey:    n.baseNoteKey,
				CommitmentCm: n.BaseNote.Cm,
				SenderID:     n.Id, // Base note is from self
			})
		}
	}

	// Scan ledger for received notes
	receivedNotes, err := n.ScanLedger()
	if err != nil {
		return nil, err
	}

	unspentNotes = append(unspentNotes, receivedNotes...)

	return unspentNotes, nil
}

// GetBalance calculates total coins and energy from all unspent notes.
func (n *Node) GetBalance() (*big.Int, *big.Int, error) {
	unspentNotes, err := n.GetUnspentNotes()
	if err != nil {
		return nil, nil, err
	}

	totalCoins := big.NewInt(0)
	totalEnergy := big.NewInt(0)

	for _, unspent := range unspentNotes {
		totalCoins.Add(totalCoins, unspent.Note.Coins)
		totalEnergy.Add(totalEnergy, unspent.Note.Energy)
	}

	return totalCoins, totalEnergy, nil
}
