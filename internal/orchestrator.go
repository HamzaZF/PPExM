// Package main - Protocol orchestrator
//
// This file implements scenario-based execution where all participants and
// auctioneer run in a single process with controlled phase transitions.
package internal

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

// ═══════════════════════════════════════════════════════════════════════════
// Orchestrator Structure
// ═══════════════════════════════════════════════════════════════════════════

// Orchestrator controls the execution of all protocol phases.
type Orchestrator struct {
	auctioneer   *Node
	participants []*Node
	ledger       *Ledger
	circuits     *Circuits
	config       *ScenarioConfig
}

// NewOrchestrator creates a new orchestrator from a scenario configuration.
func NewOrchestrator(config *ScenarioConfig, circuits *Circuits) (*Orchestrator, error) {
	// Create shared ledger
	ledger := NewLedger()
	ledger.SetCircuits(circuits)

	// Create auctioneer node
	auctioneer, err := NewAuctioneerNode("auctioneer", circuits, ledger)
	if err != nil {
		return nil, fmt.Errorf("failed to create auctioneer: %w", err)
	}

	// Create participant nodes
	participants := make([]*Node, config.NumParticipants)
	for i, pConfig := range config.Participants {
		coins := big.NewInt(pConfig.InCoin)
		energy := big.NewInt(pConfig.InEnergy)

		participant, err := NewParticipantNode(
			fmt.Sprintf("P%d", i),
			"localhost:8000",
			coins,
			energy,
			circuits,
			ledger, // Shared ledger in orchestration mode
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create participant %d: %w", i, err)
		}

		participants[i] = participant
	}

	return &Orchestrator{
		auctioneer:   auctioneer,
		participants: participants,
		ledger:       ledger,
		circuits:     circuits,
		config:       config,
	}, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Phase Execution
// ═══════════════════════════════════════════════════════════════════════════

// RunFullProtocol executes all 5 protocol phases.
func (o *Orchestrator) RunFullProtocol() error {
	fmt.Printf("Participants: %d\n", o.config.NumParticipants)
	fmt.Println()

	// Phase 1: Setup
	if err := o.runSetupPhase(); err != nil {
		return fmt.Errorf("setup phase failed: %w", err)
	}

	// Phase 2: Registration
	if err := o.runRegistrationPhase(); err != nil {
		return fmt.Errorf("registration phase failed: %w", err)
	}

	// Phase 3: Exchange
	if err := o.runExchangePhase(); err != nil {
		return fmt.Errorf("exchange phase failed: %w", err)
	}

	// Phase 4: Finalization
	if err := o.runFinalizationPhase(); err != nil {
		return fmt.Errorf("finalization phase failed: %w", err)
	}

	// Phase 5: Withdrawal (optional)
	if o.config.WithdrawalEnabled {
		if err := o.runWithdrawalPhase(); err != nil {
			return fmt.Errorf("withdrawal phase failed: %w", err)
		}
	}

	fmt.Println("\n✓ Protocol execution completed successfully")
	return nil
}

// runSetupPhase initializes all nodes and exchanges public keys.
func (o *Orchestrator) runSetupPhase() error {
	fmt.Println("PHASE 1: SETUP")
	fmt.Println("──────────────────────────────────────────────────────────")

	// Initialize auctioneer
	if err := o.auctioneer.Initialize(); err != nil {
		return fmt.Errorf("auctioneer initialization failed: %w", err)
	}
	fmt.Println("✓ Auctioneer initialized")

	// Initialize all participants
	for i, participant := range o.participants {
		if err := participant.Initialize(); err != nil {
			return fmt.Errorf("participant %d initialization failed: %w", i, err)
		}
	}
	fmt.Printf("✓ %d participants initialized\n", len(o.participants))

	// Initialize ledger with base notes
	baseNotes := make([]*Note, len(o.participants))
	for i, p := range o.participants {
		baseNotes[i] = p.BaseNote
	}
	o.ledger.InitializeWithBaseNotes(baseNotes)
	fmt.Println("✓ Ledger initialized with base notes")

	// Auctioneer already registered itself during Initialize()

	fmt.Println()
	return nil
}

// runRegistrationPhase collects encrypted orders from all participants.
func (o *Orchestrator) runRegistrationPhase() error {
	fmt.Println("PHASE 2: REGISTRATION")
	fmt.Println("──────────────────────────────────────────────────────────")

	// Transition to registration phase
	o.ledger.TransitionToPhase(PhaseRegistration)
	o.auctioneer.CurrentPhase = PhaseRegistration

	for i, participant := range o.participants {
		participant.CurrentPhase = PhaseRegistration

		// Get order from scenario
		pConfig := o.config.Participants[i]
		order := Order{
			Type:     OrderType(pConfig.Role),
			Price:    big.NewInt(pConfig.Price),
			Quantity: big.NewInt(pConfig.Quantity),
		}

		// Generate registration
		registration, err := participant.SubmitOrder(order)
		if err != nil {
			return fmt.Errorf("participant %d registration failed: %w", i, err)
		}

		// Auctioneer accepts registration
		if err := o.auctioneer.AcceptRegistration(registration); err != nil {
			return fmt.Errorf("auctioneer failed to accept registration %d: %w", i, err)
		}

		fmt.Printf("✓ Participant %d registered (%s order: price=%d, qty=%d)\n",
			i, order.Type.String(), pConfig.Price, pConfig.Quantity)
	}

	fmt.Printf("\n✓ %d registrations collected\n\n", len(o.participants))
	return nil
}

// runExchangePhase executes the auction and generates proofs.
func (o *Orchestrator) runExchangePhase() error {
	fmt.Println("PHASE 3: EXCHANGE")
	fmt.Println("──────────────────────────────────────────────────────────")

	// Transition to exchange phase
	o.ledger.TransitionToPhase(PhaseExchange)
	o.auctioneer.CurrentPhase = PhaseExchange

	// Build roles map from scenario config
	roles := make(map[int]OrderType)
	for i, pConfig := range o.config.Participants {
		roles[i] = OrderType(pConfig.Role)
	}

	// Execute auction
	_, err := o.auctioneer.ExecuteAuction(roles)
	if err != nil {
		return fmt.Errorf("auction execution failed: %w", err)
	}

	fmt.Println()

	return nil
}

// runFinalizationPhase commits the final state.
func (o *Orchestrator) runFinalizationPhase() error {
	fmt.Println("PHASE 4: FINALIZATION")
	fmt.Println("──────────────────────────────────────────────────────────")

	// Transition to finalization
	o.ledger.TransitionToPhase(PhaseFinalization)

	fmt.Println("✓ Protocol state finalized")
	fmt.Println()
	return nil
}

// runWithdrawalPhase processes emergency withdrawals.
func (o *Orchestrator) runWithdrawalPhase() error {
	fmt.Println("PHASE 5: WITHDRAWAL")
	fmt.Println("──────────────────────────────────────────────────────────")

	// Transition to withdrawal
	o.ledger.TransitionToPhase(PhaseWithdrawal)

	fmt.Println("✓ Withdrawals processed")
	fmt.Println()
	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Scenario Loading
// ═══════════════════════════════════════════════════════════════════════════

// LoadScenario loads a scenario from a JSON file.
func LoadScenario(filename string) (*ScenarioConfig, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read scenario file: %w", err)
	}

	var config ScenarioConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse scenario JSON: %w", err)
	}

	return &config, nil
}
