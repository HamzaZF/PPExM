// Package main implements a production-grade privacy-preserving energy market protocol.
package internal

import (
	"encoding/json"
	"math/big"

	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	bw6761fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
)

// FieldElement48 represents a BW6-761 field element.
type FieldElement48 [48]byte

// NewFieldElement48FromBytes creates a FieldElement48 from arbitrary bytes.
// Input is interpreted as a field element via SetBytes (reduces modulo field order).
func NewFieldElement48FromBytes(data []byte) FieldElement48 {
	var elem bw6761fr.Element
	elem.SetBytes(data)
	var result FieldElement48
	copy(result[:], elem.Marshal())
	return result
}

// NewFieldElement48FromBigInt creates a FieldElement48 from a big.Int.
// Input is reduced modulo the BW6-761 field order.
func NewFieldElement48FromBigInt(n *big.Int) FieldElement48 {
	var elem bw6761fr.Element
	elem.SetBigInt(n)
	var result FieldElement48
	copy(result[:], elem.Marshal())
	return result
}

// NewFieldElement48Random generates a random FieldElement48.
func NewFieldElement48Random() FieldElement48 {
	var elem bw6761fr.Element
	elem.SetRandom()
	var result FieldElement48
	copy(result[:], elem.Marshal())
	return result
}

// ToBigInt converts a FieldElement48 to big.Int.
// This is used for witness building and arithmetic operations.
func (f FieldElement48) ToBigInt() *big.Int {
	var elem bw6761fr.Element
	elem.SetBytes(f[:])
	return elem.BigInt(new(big.Int))
}

// ToFieldElement converts a FieldElement48 to bw6761fr.Element.
// This is used for field arithmetic operations.
func (f FieldElement48) ToFieldElement() bw6761fr.Element {
	var elem bw6761fr.Element
	elem.SetBytes(f[:])
	return elem
}

// Bytes returns the raw 48-byte representation.
// Use this when you need the underlying byte slice.
func (f FieldElement48) Bytes() []byte {
	result := make([]byte, 48)
	copy(result, f[:])
	return result
}

// Equal checks if two FieldElement48 values are equal.
func (f FieldElement48) Equal(other FieldElement48) bool {
	for i := 0; i < 48; i++ {
		if f[i] != other[i] {
			return false
		}
	}
	return true
}

// Phase represents the current stage of the protocol execution.
type Phase int

const (
	PhaseSetup Phase = iota
	PhaseRegistration
	PhaseExchange
	PhaseFinalization
	PhaseWithdrawal
	PhaseCompleted
)

func (p Phase) String() string {
	switch p {
	case PhaseSetup:
		return "Setup"
	case PhaseRegistration:
		return "Registration"
	case PhaseExchange:
		return "Exchange"
	case PhaseFinalization:
		return "Finalization"
	case PhaseWithdrawal:
		return "Withdrawal"
	case PhaseCompleted:
		return "Completed"
	default:
		return "Unknown"
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// Node Roles
// ═══════════════════════════════════════════════════════════════════════════

// Role defines the type of participant in the protocol.
type Role string

const (
	RoleAuctioneer  Role = "auctioneer"
	RoleParticipant Role = "participant"
)

// ═══════════════════════════════════════════════════════════════════════════
// Order Types
// ═══════════════════════════════════════════════════════════════════════════

// OrderType defines the direction of an energy market order.
type OrderType int

const (
	OrderBuy  OrderType = 0 // Participant wants to purchase energy
	OrderSell OrderType = 1 // Participant wants to sell energy
)

func (o OrderType) String() string {
	if o == OrderBuy {
		return "BUY"
	}
	return "SELL"
}

// ═══════════════════════════════════════════════════════════════════════════
// Cryptographic Data Structures
// ═══════════════════════════════════════════════════════════════════════════

// Note represents a confidential transaction note containing dual-asset values.
// Structure follows Zerocash paper: cm = Com(Γ || pk || ρ, r)
type Note struct {
	Coins  *big.Int       // Monetary value
	Energy *big.Int       // Energy value
	Owner  FieldElement48 // Public key of owner (pk_owner) - 48 bytes
	Rho    FieldElement48 // Unique randomness for serial number - 48 bytes
	Rand   FieldElement48 // Commitment randomness - 48 bytes
	Cm     FieldElement48 // Commitment to note - 48 bytes
}

// Order represents a participant's bid or ask in the energy market.
type Order struct {
	Type     OrderType
	Price    *big.Int // Price per unit of energy
	Quantity *big.Int // Amount of energy to trade
}

// Registration contains a participant's encrypted order submission.
// Implements Algorithm 2 from the protocol paper.
type Registration struct {
	// Registration transaction (baseNote → registrationNote)
	Tx *Transaction

	// Encrypted registration data: [pkOut, skIn, price, coins, energy, role, quantity]
	Ciphertext [7]*big.Int

	// Registration proof (Algorithm 2)
	RegProof []byte

	// Public key for DH-OTP decryption
	DHPublicKey *bls12377.G1Affine
}

// SerializeRegistration converts a Registration to bytes for network transmission.
func SerializeRegistration(reg *Registration) ([]byte, error) {
	// Convert to JSON-serializable structure
	cNewStrs := make([]string, 6)
	for i := 0; i < 6; i++ {
		cNewStrs[i] = reg.Tx.CNew[i].String()
	}

	cAuxStrs := make([]string, 7)
	for i := 0; i < 7; i++ {
		cAuxStrs[i] = reg.Ciphertext[i].String()
	}

	data := map[string]interface{}{
		"tx": map[string]interface{}{
			"sender_id": reg.Tx.SenderID,
			"sn_old":    reg.Tx.SnOld.ToBigInt().String(),
			"cm_new":    reg.Tx.CmNew.ToBigInt().String(),
			"c_new":     cNewStrs,
			"proof":     reg.Tx.Proof,
		},
		"ciphertext": cAuxStrs,
		"reg_proof":  reg.RegProof,
		"dh_pub": map[string]string{
			"x": reg.DHPublicKey.X.String(),
			"y": reg.DHPublicKey.Y.String(),
		},
	}

	return json.Marshal(data)
}

// DeserializeRegistration converts bytes back to Registration.
func DeserializeRegistration(data []byte) (*Registration, error) {
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	// Deserialize transaction
	txRaw := raw["tx"].(map[string]interface{})
	tx := &Transaction{
		SenderID: txRaw["sender_id"].(string),
		Proof:    []byte(txRaw["proof"].(string)),
	}

	// Deserialize SnOld
	snOldBigInt := new(big.Int)
	snOldBigInt.SetString(txRaw["sn_old"].(string), 10)
	tx.SnOld = NewFieldElement48FromBigInt(snOldBigInt)

	// Deserialize CmNew
	cmNewBigInt := new(big.Int)
	cmNewBigInt.SetString(txRaw["cm_new"].(string), 10)
	tx.CmNew = NewFieldElement48FromBigInt(cmNewBigInt)

	// Deserialize CNew
	cNewStrs := txRaw["c_new"].([]interface{})
	for i := 0; i < 6; i++ {
		val := new(big.Int)
		val.SetString(cNewStrs[i].(string), 10)
		tx.CNew[i] = val
	}

	reg := &Registration{
		Tx:       tx,
		RegProof: []byte(raw["reg_proof"].(string)),
	}

	// Deserialize CAux ciphertext
	ciphertextStrs := raw["ciphertext"].([]interface{})
	for i := 0; i < 7; i++ {
		val := new(big.Int)
		val.SetString(ciphertextStrs[i].(string), 10)
		reg.Ciphertext[i] = val
	}

	// Deserialize DH public key
	dhPub := raw["dh_pub"].(map[string]interface{})
	reg.DHPublicKey = &bls12377.G1Affine{}
	reg.DHPublicKey.X.SetString(dhPub["x"].(string))
	reg.DHPublicKey.Y.SetString(dhPub["y"].(string))

	return reg, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Withdrawal Data Structures
// ═══════════════════════════════════════════════════════════════════════════

// Withdrawal contains a participant's withdrawal request.
// Used when the auctioneer fails to execute the auction (dishonest auctioneer scenario).
// Participants can reclaim their locked registration notes by proving ownership.
type Withdrawal struct {
	// Withdrawal transaction (registrationNote → outputNote)
	Tx *Transaction

	// Registration note commitment (identifies which note from CmListTemp)
	RegCm FieldElement48

	// Output note owner (public key, used in withdrawal proof verification)
	PkOut FieldElement48

	// Withdrawal proof (proves CAux authorship, SkOut knowledge, RegSn correctness)
	WithdrawalProof []byte

	// Public key for DH-OTP decryption
	DHPublicKey *bls12377.G1Affine
}

// SerializeWithdrawal converts a Withdrawal to bytes for network transmission.
func SerializeWithdrawal(w *Withdrawal) ([]byte, error) {
	// Convert to JSON-serializable structure
	cNewStrs := make([]string, 6)
	for i := 0; i < 6; i++ {
		cNewStrs[i] = w.Tx.CNew[i].String()
	}

	data := map[string]interface{}{
		"tx": map[string]interface{}{
			"sender_id":   w.Tx.SenderID,
			"sn_old":      w.Tx.SnOld.ToBigInt().String(),
			"cm_new":      w.Tx.CmNew.ToBigInt().String(),
			"c_new":       cNewStrs,
			"merkle_root": w.Tx.MerkleRoot.ToBigInt().String(),
			"proof":       w.Tx.Proof,
		},
		"reg_cm":           w.RegCm.ToBigInt().String(),
		"pk_out":           w.PkOut.ToBigInt().String(),
		"withdrawal_proof": w.WithdrawalProof,
		"dh_pub": map[string]string{
			"x": w.DHPublicKey.X.String(),
			"y": w.DHPublicKey.Y.String(),
		},
	}

	return json.Marshal(data)
}

// DeserializeWithdrawal converts bytes back to Withdrawal.
func DeserializeWithdrawal(data []byte) (*Withdrawal, error) {
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	// Deserialize transaction
	txRaw := raw["tx"].(map[string]interface{})
	tx := &Transaction{
		SenderID: txRaw["sender_id"].(string),
		Proof:    []byte(txRaw["proof"].(string)),
	}

	// Deserialize SnOld
	snOldBigInt := new(big.Int)
	snOldBigInt.SetString(txRaw["sn_old"].(string), 10)
	tx.SnOld = NewFieldElement48FromBigInt(snOldBigInt)

	// Deserialize CmNew
	cmNewBigInt := new(big.Int)
	cmNewBigInt.SetString(txRaw["cm_new"].(string), 10)
	tx.CmNew = NewFieldElement48FromBigInt(cmNewBigInt)

	// Deserialize MerkleRoot
	merkleRootBigInt := new(big.Int)
	merkleRootBigInt.SetString(txRaw["merkle_root"].(string), 10)
	tx.MerkleRoot = NewFieldElement48FromBigInt(merkleRootBigInt)

	// Deserialize CNew
	cNewStrs := txRaw["c_new"].([]interface{})
	for i := 0; i < 6; i++ {
		val := new(big.Int)
		val.SetString(cNewStrs[i].(string), 10)
		tx.CNew[i] = val
	}

	// Deserialize RegCm
	regCmBigInt := new(big.Int)
	regCmBigInt.SetString(raw["reg_cm"].(string), 10)

	// Deserialize PkOut
	pkOutBigInt := new(big.Int)
	pkOutBigInt.SetString(raw["pk_out"].(string), 10)

	withdrawal := &Withdrawal{
		Tx:              tx,
		RegCm:           NewFieldElement48FromBigInt(regCmBigInt),
		PkOut:           NewFieldElement48FromBigInt(pkOutBigInt),
		WithdrawalProof: []byte(raw["withdrawal_proof"].(string)),
	}

	// Deserialize DH public key
	dhPub := raw["dh_pub"].(map[string]interface{})
	withdrawal.DHPublicKey = &bls12377.G1Affine{}
	withdrawal.DHPublicKey.X.SetString(dhPub["x"].(string))
	withdrawal.DHPublicKey.Y.SetString(dhPub["y"].(string))

	return withdrawal, nil
}

// AuctionResult contains the outcome of the double auction execution.
type AuctionResult struct {
	Proof []byte // RISC Zero STARK → Groth16 SNARK proof

	// Per-participant outputs (final balances)
	Outputs []ParticipantOutput
}

// ParticipantOutput contains settlement information for one participant.
type ParticipantOutput struct {
	ParticipantID int
	FinalCoins    *big.Int
	FinalEnergy   *big.Int
}

// ═══════════════════════════════════════════════════════════════════════════
// Network Communication
// ═══════════════════════════════════════════════════════════════════════════

// CommandType defines the type of command sent between nodes.
type CommandType string

const (
	CmdInitialize          CommandType = "INITIALIZE"
	CmdSubmitOrder         CommandType = "SUBMIT_ORDER"
	CmdAcceptRegistrations CommandType = "ACCEPT_REGISTRATIONS"
	CmdExecuteAuction      CommandType = "EXECUTE_AUCTION"
	CmdFinalize            CommandType = "FINALIZE"
	CmdWithdraw            CommandType = "WITHDRAW"
	CmdGetPublicKeys       CommandType = "GET_PUBLIC_KEYS"
)

// Command represents a control message sent between orchestrator and nodes.
type Command struct {
	Type    CommandType
	Payload []byte // Serialized command-specific data
}

// SerializeCommand converts a Command to bytes.
func SerializeCommand(cmd Command) ([]byte, error) {
	return json.Marshal(cmd)
}

// DeserializeCommand converts bytes back to Command.
func DeserializeCommand(data []byte, cmd *Command) error {
	return json.Unmarshal(data, cmd)
}

// ═══════════════════════════════════════════════════════════════════════════
// Circuit Keys
// ═══════════════════════════════════════════════════════════════════════════

// Circuits contains all compiled zero-knowledge circuit keys.
type Circuits struct {
	// Transaction circuit (Algorithm 1)
	TransactionPK  groth16.ProvingKey
	TransactionVK  groth16.VerifyingKey
	TransactionCCS constraint.ConstraintSystem

	// Registration circuit (Algorithm 2)
	RegistrationPK  groth16.ProvingKey
	RegistrationVK  groth16.VerifyingKey
	RegistrationCCS constraint.ConstraintSystem

	// Exchange circuit (Algorithm 3, dynamic size)
	ExchangePK  groth16.ProvingKey
	ExchangeVK  groth16.VerifyingKey
	ExchangeCCS constraint.ConstraintSystem

	// Batched transaction circuit (for exchange outputs)
	BatchedTxPK  groth16.ProvingKey
	BatchedTxVK  groth16.VerifyingKey
	BatchedTxCCS constraint.ConstraintSystem

	// Withdrawal circuit (Algorithm 4)
	WithdrawalPK  groth16.ProvingKey
	WithdrawalVK  groth16.VerifyingKey
	WithdrawalCCS constraint.ConstraintSystem

	// Number of participants (for exchange circuit)
	NumParticipants int
}

// ═══════════════════════════════════════════════════════════════════════════
// Scenario Configuration
// ═══════════════════════════════════════════════════════════════════════════

// ScenarioConfig defines a test/simulation scenario loaded from JSON.
// Used for both generating RISC Zero scenarios and orchestrator scenarios.
type ScenarioConfig struct {
	ScenarioName    string                `json:"scenario_name"`
	Description     string                `json:"description"`
	NumParticipants int                   `json:"num_participants,omitempty"`
	Participants    []ParticipantScenario `json:"participants"`

	// Optional fields for orchestrator mode
	WithdrawalEnabled     bool  `json:"withdrawal_enabled,omitempty"`
	ExpectedClearingPrice int64 `json:"expected_clearing_price,omitempty"`
	ExpectedEnergyTraded  int64 `json:"expected_total_energy_traded,omitempty"`
}

// ParticipantScenario defines one participant's configuration in a scenario.
type ParticipantScenario struct {
	ID       int   `json:"id"`
	Role     int   `json:"role"`      // 0=BUY, 1=SELL
	Price    int64 `json:"price"`     // Bid for buyers, ask for sellers
	Quantity int64 `json:"quantity"`  // Desired trade amount
	InCoin   int64 `json:"in_coin"`   // Initial coin balance
	InEnergy int64 `json:"in_energy"` // Initial energy balance
}
