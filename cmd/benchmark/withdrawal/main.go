// Package main - Minimal Withdrawal Circuit Benchmark
//
// This program benchmarks ONLY the withdrawal circuit in isolation.
// No protocol phases, no registration, just pure circuit metrics.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	bls12377_fr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"protocol_prod/internal"
)

func main() {
	// Parse command line arguments
	if len(os.Args) < 2 {
		fmt.Println("Usage: ./benchmark_withdrawal_only <num_participants>")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  ./benchmark_withdrawal_only 10   # Benchmark 10 withdrawal proofs")
		fmt.Println("  ./benchmark_withdrawal_only 100  # Benchmark 100 withdrawal proofs")
		os.Exit(1)
	}

	var numParticipants int
	_, err := fmt.Sscanf(os.Args[1], "%d", &numParticipants)
	if err != nil || numParticipants <= 0 {
		fmt.Printf("❌ Invalid number of participants: %s\n", os.Args[1])
		os.Exit(1)
	}

	fmt.Println("╔════════════════════════════════════════════════════════╗")
	fmt.Println("║   WITHDRAWAL CIRCUIT BENCHMARK (ISOLATED)              ║")
	fmt.Println("╚════════════════════════════════════════════════════════╝")
	fmt.Printf("\nNumber of participants: %d\n", numParticipants)
	fmt.Println()

	// Create benchmark collector
	timestamp := time.Now().Format("2006-01-02_150405")
	benchmarkName := fmt.Sprintf("Withdrawal_Isolated_N%d", numParticipants)

	// ═══════════════════════════════════════════════════════════════════
	// STEP 1: COMPILE CIRCUIT
	// ═══════════════════════════════════════════════════════════════════
	fmt.Println("=== COMPILING WITHDRAWAL CIRCUIT ===")
	fmt.Println()

	compileStart := time.Now()

	circuit := &internal.WithdrawalCircuit{}
	ccs, err := frontend.Compile(ecc.BW6_761.ScalarField(), r1cs.NewBuilder, circuit)
	if err != nil {
		fmt.Printf("❌ Compilation failed: %v\n", err)
		os.Exit(1)
	}

	compileTime := time.Since(compileStart)
	constraints := ccs.GetNbConstraints()

	fmt.Printf("✓ Circuit compiled successfully\n")
	fmt.Printf("  Constraints: %d\n", constraints)
	fmt.Printf("  Compile time: %v\n", compileTime)
	fmt.Println()

	// ═══════════════════════════════════════════════════════════════════
	// STEP 2: SETUP (GENERATE PROVING/VERIFYING KEYS)
	// ═══════════════════════════════════════════════════════════════════
	fmt.Println("=== GENERATING PROVING/VERIFYING KEYS ===")
	fmt.Println()

	setupStart := time.Now()

	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		fmt.Printf("❌ Setup failed: %v\n", err)
		os.Exit(1)
	}

	setupTime := time.Since(setupStart)

	fmt.Printf("✓ Keys generated successfully\n")
	fmt.Printf("  Setup time: %v\n", setupTime)
	fmt.Println()

	// ═══════════════════════════════════════════════════════════════════
	// STEP 3: GENERATE N WITHDRAWAL PROOFS
	// ═══════════════════════════════════════════════════════════════════
	fmt.Printf("=== GENERATING %d WITHDRAWAL PROOFS ===\n", numParticipants)
	fmt.Println()

	provingTimes := make([]time.Duration, numParticipants)
	verificationTimes := make([]time.Duration, numParticipants)
	var totalProvingTime time.Duration
	var totalVerificationTime time.Duration
	var proofSize int

	for i := 0; i < numParticipants; i++ {
		if i%10 == 0 || numParticipants <= 20 {
			fmt.Printf("  Participant %d/%d...\n", i+1, numParticipants)
		}

		// Create unique witness for each participant
		witness := createDummyWithdrawalWitness()
		w, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField())
		if err != nil {
			fmt.Printf("❌ Witness creation failed for participant %d: %v\n", i, err)
			os.Exit(1)
		}

		// Generate proof
		proveStart := time.Now()
		proof, err := groth16.Prove(ccs, pk, w)
		if err != nil {
			fmt.Printf("❌ Proving failed for participant %d: %v\n", i, err)
			os.Exit(1)
		}
		provingTimes[i] = time.Since(proveStart)
		totalProvingTime += provingTimes[i]

		// Get proof size (only once)
		if i == 0 {
			var proofBuf bytes.Buffer
			proof.WriteTo(&proofBuf)
			proofSize = proofBuf.Len()
		}

		// Verify proof
		publicWitness, err := frontend.NewWitness(witness, ecc.BW6_761.ScalarField(), frontend.PublicOnly())
		if err != nil {
			fmt.Printf("❌ Public witness creation failed for participant %d: %v\n", i, err)
			os.Exit(1)
		}

		verifyStart := time.Now()
		err = groth16.Verify(proof, vk, publicWitness)
		verificationTimes[i] = time.Since(verifyStart)
		totalVerificationTime += verificationTimes[i]

		if err != nil {
			fmt.Printf("❌ Verification failed for participant %d: %v\n", i, err)
			os.Exit(1)
		}
	}

	avgProvingTime := totalProvingTime / time.Duration(numParticipants)
	avgVerificationTime := totalVerificationTime / time.Duration(numParticipants)

	fmt.Println()
	fmt.Printf("✓ All %d proofs generated and verified successfully\n", numParticipants)
	fmt.Printf("  Total proving time: %v\n", totalProvingTime)
	fmt.Printf("  Avg proving time:   %v\n", avgProvingTime)
	fmt.Printf("  Proof size:         %d bytes\n", proofSize)
	fmt.Println()

	// ═══════════════════════════════════════════════════════════════════
	// STEP 4: SAVE RESULTS TO JSON
	// ═══════════════════════════════════════════════════════════════════
	results := map[string]interface{}{
		"scenario_name":      benchmarkName,
		"num_participants":   numParticipants,
		"timestamp":          timestamp,
		"curve":              "BW6-761",
		"circuit_metrics": map[string]interface{}{
			"withdrawal_circuit": map[string]interface{}{
				"constraints":             constraints,
				"compile_time_ms":         compileTime.Milliseconds(),
				"setup_time_ms":           setupTime.Milliseconds(),
				"total_proving_time_ms":   totalProvingTime.Milliseconds(),
				"avg_proving_time_ms":     avgProvingTime.Milliseconds(),
				"total_verification_ms":   totalVerificationTime.Milliseconds(),
				"avg_verification_ms":     avgVerificationTime.Milliseconds(),
				"proof_size_bytes":        proofSize,
			},
		},
		"total_time_ms": (compileTime + setupTime + totalProvingTime + totalVerificationTime).Milliseconds(),
	}

	// Save to benchmarks/withdrawal/ directory
	outputDir := "benchmarks/withdrawal"
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Printf("⚠ Warning: Could not create output directory: %v\n", err)
	} else {
		outputPath := fmt.Sprintf("%s/%s_BW6761_N%d.json", outputDir, timestamp, numParticipants)
		jsonData, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			fmt.Printf("⚠ Warning: Could not marshal JSON: %v\n", err)
		} else {
			if err := os.WriteFile(outputPath, jsonData, 0644); err != nil {
				fmt.Printf("⚠ Warning: Could not write results: %v\n", err)
			} else {
				fmt.Printf("✓ Results saved to: %s\n", outputPath)
				fmt.Println()
			}
		}
	}

	// ═══════════════════════════════════════════════════════════════════
	// STEP 5: FINAL REPORT
	// ═══════════════════════════════════════════════════════════════════
	fmt.Println("╔════════════════════════════════════════════════════════╗")
	fmt.Println("║   WITHDRAWAL CIRCUIT BENCHMARK RESULTS                 ║")
	fmt.Println("╚════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Printf("Circuit:          Withdrawal (Isolated)\n")
	fmt.Printf("Curve:            BW6-761\n")
	fmt.Printf("Constraints:      %d\n", constraints)
	fmt.Printf("Participants:     %d\n", numParticipants)
	fmt.Println()
	fmt.Printf("Compile time:     %v\n", compileTime)
	fmt.Printf("Setup time:       %v\n", setupTime)
	fmt.Printf("Total proving:    %v (%d proofs)\n", totalProvingTime, numParticipants)
	fmt.Printf("Avg proving:      %v per proof\n", avgProvingTime)
	fmt.Printf("Total verify:     %v\n", totalVerificationTime)
	fmt.Printf("Avg verify:       %v per proof\n", avgVerificationTime)
	fmt.Println()
	fmt.Printf("Proof size:       %d bytes (%.2f KB)\n", proofSize, float64(proofSize)/1024.0)
	fmt.Println()
	fmt.Printf("Total time:       %v\n", compileTime+setupTime+totalProvingTime+totalVerificationTime)
	fmt.Println()
	fmt.Println("✓ Benchmark complete!")
}

// createDummyWithdrawalWitness creates a cryptographically valid witness.
// All values are computed to satisfy circuit constraints.
func createDummyWithdrawalWitness() *internal.WithdrawalCircuit {
	// Generate BLS12-377 elliptic curve points for DH keys
	var g1Gen, _, _, _ = bls12377.Generators()
	var g bls12377.G1Affine
	g.FromJacobian(&g1Gen)

	// Generate random ephemeral keys (skIn, pkIn)
	var skInFr bls12377_fr.Element
	skInFr.SetRandom()
	skIn := skInFr.BigInt(new(big.Int))
	pkIn := internal.ComputePublicKeyFromBigInt(skIn) // MiMC(skIn)

	// Generate random output keys (skOut, pkOut)
	var skOutFr bls12377_fr.Element
	skOutFr.SetRandom()
	skOut := skOutFr.BigInt(new(big.Int))
	pkOut := internal.ComputePublicKeyFromBigInt(skOut) // MiMC(skOut)

	// Generate random registration note components
	coins := big.NewInt(1000)
	energy := big.NewInt(100)

	var rhoInFr, randInFr bls12377_fr.Element
	rhoInFr.SetRandom()
	randInFr.SetRandom()
	rhoIn := internal.NewFieldElement48FromBigInt(rhoInFr.BigInt(new(big.Int)))
	randIn := internal.NewFieldElement48FromBigInt(randInFr.BigInt(new(big.Int)))

	// Compute registration note commitment: MiMC(coins, energy, pkIn, rhoIn, randIn)
	regCm := internal.ComputeNoteCommitment(coins, energy, pkIn, rhoIn, randIn)

	// Compute registration serial number: PRF(skIn, rhoIn)
	regSn := internal.ComputeSerialNumber(internal.NewFieldElement48FromBigInt(skIn), rhoIn)

	// Generate random DH private key for participant
	var dhPrivFr bls12377_fr.Element
	dhPrivFr.SetRandom()
	dhPriv := dhPrivFr.BigInt(new(big.Int))

	// Compute DH public keys
	// G_r = G^dhPriv
	var dhPrivScalar big.Int
	dhPrivScalar.Set(dhPriv)
	var gr bls12377.G1Jac
	gr.ScalarMultiplication(&g1Gen, &dhPrivScalar)
	var grAffine bls12377.G1Affine
	grAffine.FromJacobian(&gr)

	// Generate random auctioneer DH key
	var auctDHPrivFr bls12377_fr.Element
	auctDHPrivFr.SetRandom()
	auctDHPriv := auctDHPrivFr.BigInt(new(big.Int))

	// G_b = G^auctDHPriv (auctioneer's public key)
	var gb bls12377.G1Jac
	gb.ScalarMultiplication(&g1Gen, auctDHPriv)
	var gbAffine bls12377.G1Affine
	gbAffine.FromJacobian(&gb)

	// Compute shared secret: EncKey = G_b^dhPriv
	var encKeyJac bls12377.G1Jac
	encKeyJac.ScalarMultiplication(&gb, &dhPrivScalar)
	var encKey bls12377.G1Affine
	encKey.FromJacobian(&encKeyJac)

	// Order data (plaintext values)
	price := big.NewInt(50)
	role := int64(0) // BUY
	quantity := big.NewInt(10)

	// Encrypt order data using DH-OTP: CAux = internal.EncryptRegistrationData(...)
	sharedSecret := &encKey
	cAux := internal.EncryptRegistrationData(
		sharedSecret,
		pkOut,          // Output public key
		skIn,           // Registration secret key
		price,          // Order price
		coins,          // Registration coins
		energy,         // Registration energy
		role,           // Order type (BUY/SELL)
		quantity.Int64(), // Order quantity
	)

	// Build witness with cryptographically valid values
	witness := &internal.WithdrawalCircuit{
		// Public inputs
		RegSn:  regSn.ToBigInt().String(),
		PkOut:  pkOut.ToBigInt().String(),
		G:      internal.ToGnarkG1(g),
		G_b:    internal.ToGnarkG1(gbAffine),
		G_r:    internal.ToGnarkG1(grAffine),

		// CAux (7 encrypted values)
		CAux: [7]frontend.Variable{
			cAux[0].String(),
			cAux[1].String(),
			cAux[2].String(),
			cAux[3].String(),
			cAux[4].String(),
			cAux[5].String(),
			cAux[6].String(),
		},

		// Private inputs - Registration note
		RegCm:    regCm.ToBigInt().String(),
		InCoin:   coins.String(),
		InEnergy: energy.String(),
		RhoIn:    rhoIn.ToBigInt().String(),
		RandIn:   randIn.ToBigInt().String(),
		PkIn:     pkIn.ToBigInt().String(),
		SkIn:     skIn.String(),

		// Private inputs - Order plaintext
		Price:    price.String(),
		Role:     int(role),
		Quantity: quantity.String(),

		// Private inputs - Output control
		SkOut: skOut.String(),

		// Private inputs - DH
		R:      dhPriv.String(),
		EncKey: internal.ToGnarkG1(encKey),
	}

	return witness
}
