// Package main - Privacy-Preserving Auction Protocol Demo
//
// This program loads a scenario file and executes the full protocol.
// Usage: ./protocol_prod [--withdrawal] scenarios/auction_N10.json
package main

import (
	"flag"
	"fmt"
	"math/big"
	"os"
	"time"

	"protocol_prod/internal"
)

// ═══════════════════════════════════════════════════════════════════════════
// Auction Environment Setup
// ═══════════════════════════════════════════════════════════════════════════

type AuctionEnvironment struct {
	Auctioneer   *internal.Node
	Participants []*internal.Node
	Ledger       *internal.Ledger
	Circuits     *internal.Circuits
}

func setupAuction(config *internal.ScenarioConfig, benchmarkCollector *internal.BenchmarkCollector, disableCache bool) *AuctionEnvironment {
	fmt.Println("\n=== PHASE 1: SETUP ===")
	fmt.Printf("Scenario: %s\n", config.ScenarioName)
	fmt.Printf("Number of participants: %d\n", len(config.Participants))
	if disableCache {
		fmt.Println("Cache: DISABLED (circuits will be compiled fresh)")
	}

	// Compile circuits with benchmark collection
	circuits, err := internal.LoadOrCompileCircuitsWithBenchmark(len(config.Participants), ".cache", benchmarkCollector, disableCache)
	if err != nil {
		panic(fmt.Sprintf("Circuit compilation failed: %v", err))
	}

	// Create shared ledger
	ledger := internal.NewLedger()
	ledger.SetCircuits(circuits)
	ledger.BenchmarkCollector = benchmarkCollector

	// Create auctioneer
	auctioneer, err := internal.NewAuctioneerNode("Auctioneer", circuits, ledger)
	if err != nil {
		panic(err)
	}
	auctioneer.BenchmarkCollector = benchmarkCollector
	if err := auctioneer.Initialize(); err != nil {
		panic(err)
	}
	fmt.Println("✓ Auctioneer initialized")

	// Create participants from scenario
	participants := make([]*internal.Node, len(config.Participants))
	baseNotes := make([]*internal.Note, len(config.Participants))

	for i, pConfig := range config.Participants {
		name := fmt.Sprintf("P%d", i)
		coins := big.NewInt(pConfig.InCoin)
		energy := big.NewInt(pConfig.InEnergy)

		p, err := internal.NewParticipantNode(name, "", coins, energy, circuits, ledger)
		if err != nil {
			panic(err)
		}
		p.BenchmarkCollector = benchmarkCollector
		p.Initialize()

		participants[i] = p
		baseNotes[i] = p.BaseNote
	}

	ledger.InitializeWithBaseNotes(baseNotes)
	fmt.Printf("✓ %d participants initialized\n", len(participants))
	fmt.Println()

	return &AuctionEnvironment{
		Auctioneer:   auctioneer,
		Participants: participants,
		Ledger:       ledger,
		Circuits:     circuits,
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// Phase 2: Registration
// ═══════════════════════════════════════════════════════════════════════════

func runRegistrationPhase(env *AuctionEnvironment, config *internal.ScenarioConfig) {
	fmt.Println("=== PHASE 2: REGISTRATION ===")
	fmt.Println()

	// Transition to registration phase
	env.Ledger.TransitionToPhase(internal.PhaseRegistration)
	env.Auctioneer.CurrentPhase = internal.PhaseRegistration

	fmt.Println("Participants submitting orders...")
	fmt.Println()

	for i, participant := range env.Participants {
		participant.CurrentPhase = internal.PhaseRegistration

		// Get order from scenario
		pConfig := config.Participants[i]
		order := internal.Order{
			Type:     internal.OrderType(pConfig.Role),
			Price:    big.NewInt(pConfig.Price),
			Quantity: big.NewInt(pConfig.Quantity),
		}

		// Submit order (creates registration)
		fmt.Printf("[%d] %s registering...\n", i+1, participant.Id)
		fmt.Printf("    Role:     %s\n", order.Type.String())
		fmt.Printf("    Price:    %s\n", order.Price.String())
		fmt.Printf("    Quantity: %s\n", order.Quantity.String())

		registration, err := participant.SubmitOrder(order)
		if err != nil {
			panic(fmt.Sprintf("Participant %s registration failed: %v", participant.Id, err))
		}

		// Auctioneer accepts registration
		if err := env.Auctioneer.AcceptRegistration(registration); err != nil {
			panic(fmt.Sprintf("Auctioneer failed to accept registration from %s: %v", participant.Id, err))
		}

		fmt.Printf("    ✓ Registration accepted by auctioneer\n")
		fmt.Println()
	}

	fmt.Printf("✓ Registration phase complete: %d orders collected\n", len(env.Auctioneer.Registrations))
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════════════════
// Display Functions
// ═══════════════════════════════════════════════════════════════════════════

func displayInitialState(env *AuctionEnvironment) {
	fmt.Println("=== INITIAL STATE ===")
	fmt.Println()

	fmt.Println("Buyers (have coins, want energy):")
	for i := 0; i < len(env.Participants)/2; i++ {
		p := env.Participants[i]
		coins, energy, _ := p.GetBalance()
		fmt.Printf("  %-8s coins: %4s  energy: %3s\n", p.Id, coins.String(), energy.String())
	}
	fmt.Println()

	fmt.Println("Sellers (have energy, want coins):")
	for i := len(env.Participants) / 2; i < len(env.Participants); i++ {
		p := env.Participants[i]
		coins, energy, _ := p.GetBalance()
		fmt.Printf("  %-8s coins: %4s  energy: %3s\n", p.Id, coins.String(), energy.String())
	}
	fmt.Println()
}

func displayLedgerState(env *AuctionEnvironment) {
	fmt.Println("=== LEDGER STATE ===")
	fmt.Printf("Phase:             %s\n", env.Ledger.GetCurrentPhase().String())
	fmt.Printf("Total commitments: %d\n", env.Ledger.CmList.GetLeafCount())
	fmt.Printf("Temp commitments:  %d\n", env.Ledger.CmListTemp.GetLeafCount())
	fmt.Printf("Spent notes:       %d\n", len(env.Ledger.SnList))
	fmt.Printf("Temp spent notes:  %d\n", len(env.Ledger.SnListTemp))
	fmt.Printf("Transactions:      %d\n", len(env.Ledger.TxList))
	fmt.Printf("Temp transactions: %d\n", len(env.Ledger.TxListTemp))
	fmt.Printf("Auxiliary data:    %d entries\n", len(env.Ledger.AuxList))

	merkleRoot := env.Ledger.GetMerkleRoot()
	fmt.Printf("Merkle root:       %x...\n", merkleRoot.Bytes()[:8])
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════════════════
// Phase 3: Exchange
// ═══════════════════════════════════════════════════════════════════════════

func runExchangePhase(env *AuctionEnvironment, config *internal.ScenarioConfig) {
	fmt.Println("=== PHASE 3: EXCHANGE ===")
	fmt.Println()

	// Transition to exchange phase
	env.Ledger.TransitionToPhase(internal.PhaseExchange)
	env.Auctioneer.CurrentPhase = internal.PhaseExchange

	// Build roles map from scenario
	roles := make(map[int]internal.OrderType)
	for i, pConfig := range config.Participants {
		roles[i] = internal.OrderType(pConfig.Role)
	}

	// Execute auction
	startTime := time.Now()
	result, err := env.Auctioneer.ExecuteAuction(roles)
	if err != nil {
		panic(fmt.Sprintf("Auction execution failed: %v", err))
	}
	elapsed := time.Since(startTime)

	fmt.Printf("✓ Execution time: %v\n", elapsed)
	fmt.Println()

	// Display participant outcomes
	fmt.Println("Participant outcomes:")
	for i, output := range result.Outputs {
		role := "BUYER "
		if i >= len(env.Participants)/2 {
			role = "SELLER"
		}
		fmt.Printf("  [%d] %s: coins=%s, energy=%s\n",
			i, role, output.FinalCoins.String(), output.FinalEnergy.String())
	}
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════════════════
// Phase 4: Finalization
// ═══════════════════════════════════════════════════════════════════════════

func runFinalizationPhase(env *AuctionEnvironment) {
	fmt.Println("=== PHASE 4: FINALIZATION ===")
	fmt.Println()

	// Transition to finalization
	env.Ledger.TransitionToPhase(internal.PhaseFinalization)

	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════════════════
// Phase 5: Withdrawal
// ═══════════════════════════════════════════════════════════════════════════

func runWithdrawalPhase(env *AuctionEnvironment, config *internal.ScenarioConfig) {
	fmt.Println("=== PHASE 5: WITHDRAWAL ===")
	fmt.Println("Participants reclaiming locked registration notes...")
	fmt.Println()

	// Transition to withdrawal phase
	env.Ledger.TransitionToPhase(internal.PhaseWithdrawal)

	// Track successful withdrawals
	successfulWithdrawals := 0

	// Each participant withdraws their registration note
	for i, participant := range env.Participants {
		participant.CurrentPhase = internal.PhaseWithdrawal

		fmt.Printf("[%d] %s withdrawing registration...\n", i+1, participant.Id)

		// Generate withdrawal (transaction + proof)
		withdrawal, err := participant.Withdraw()
		if err != nil {
			fmt.Printf("    ✗ Withdrawal failed: %v\n", err)
			continue
		}

		// Submit to ledger (ledger verifies both proofs atomically)
		if err := env.Ledger.SubmitWithdrawal(withdrawal); err != nil {
			fmt.Printf("    ✗ Ledger rejected withdrawal: %v\n", err)
			continue
		}

		fmt.Printf("    ✓ Withdrawal successful (RegSn: %x..., CmOut: %x...)\n",
			withdrawal.Tx.SnOld[:4], withdrawal.Tx.CmNew[:4])
		successfulWithdrawals++
	}

	fmt.Println()
	fmt.Printf("✓ Withdrawal phase complete: %d/%d participants withdrew successfully\n",
		successfulWithdrawals, len(env.Participants))
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════════════════
// Final State Display
// ═══════════════════════════════════════════════════════════════════════════

func displayFinalState(env *AuctionEnvironment) {
	fmt.Println("=== FINAL STATE ===")
	fmt.Println()

	fmt.Println("Participants after auction:")
	for i, p := range env.Participants {
		role := "BUYER "
		if i >= len(env.Participants)/2 {
			role = "SELLER"
		}

		fmt.Printf("  %-8s (%s)\n", p.Id, role)
	}
	fmt.Println()

	displayLedgerState(env)
}

// ═══════════════════════════════════════════════════════════════════════════
// Main Entry Point
// ═══════════════════════════════════════════════════════════════════════════

func main() {
	// Parse command-line flags
	withdrawalMode := flag.Bool("withdrawal", false, "Enable withdrawal mode (dishonest auctioneer scenario)")
	noCache := flag.Bool("no-cache", false, "Disable circuit caching (saves disk space, increases compile time)")
	flag.Parse()

	// Check command line arguments
	if flag.NArg() < 1 {
		fmt.Println("Usage: ./protocol_prod [--withdrawal] [--no-cache] <scenario_file>")
		fmt.Println()
		fmt.Println("Flags:")
		fmt.Println("  --withdrawal    Enable withdrawal mode (simulates dishonest auctioneer)")
		fmt.Println("  --no-cache      Disable circuit caching (saves ~1.5GB disk per N)")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  ./protocol_prod scenarios/auction_N10.json")
		fmt.Println("  ./protocol_prod --withdrawal scenarios/auction_N10.json")
		fmt.Println("  ./protocol_prod --no-cache scenarios/auction_N10.json")
		fmt.Println()
		fmt.Println("Generate a scenario with:")
		fmt.Println("  python3 scripts/generate_auction_scenario.py 10 -o scenarios/auction_N10.json")
		os.Exit(1)
	}

	scenarioFile := flag.Arg(0)

	// Load scenario
	fmt.Printf("Loading scenario from: %s\n", scenarioFile)
	config, err := internal.LoadScenario(scenarioFile)
	if err != nil {
		panic(fmt.Sprintf("Failed to load scenario: %v", err))
	}

	// Create benchmark collector
	benchmarkCollector := internal.NewBenchmarkCollector(scenarioFile)

	// Setup auction environment with benchmarking
	env := setupAuction(config, benchmarkCollector, *noCache)

	// Display initial state
	displayInitialState(env)

	// Run registration phase with scenario data
	runRegistrationPhase(env, config)

	// Conditional execution: withdrawal OR auction
	if *withdrawalMode {
		// Withdrawal mode: Simulate dishonest auctioneer
		fmt.Println("\n⚠️  WITHDRAWAL MODE ENABLED")
		fmt.Println("Simulating dishonest auctioneer - skipping auction execution")
		fmt.Println()

		// Run withdrawal phase (participants reclaim locked funds)
		runWithdrawalPhase(env, config)
	} else {
		// Normal mode: Run auction
		// Run exchange phase with scenario data
		runExchangePhase(env, config)

		// Run finalization phase
		runFinalizationPhase(env)
	}

	// Display final state
	displayFinalState(env)

	fmt.Println("✓ Full protocol execution complete")

	// Save benchmark report
	reportPath, err := benchmarkCollector.SaveReport("benchmarks")
	if err != nil {
		fmt.Printf("\nWarning: Failed to save benchmark report: %v\n", err)
	} else {
		fmt.Printf("\n✓ Benchmark report saved to: %s\n", reportPath)
	}
}
