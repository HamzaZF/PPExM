// integration.go handles the RISC Zero → Circom → gnark proof pipeline
package risc0_go

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/math/emulated"
	recursion "github.com/consensys/gnark/std/recursion/groth16"
)

// ═══════════════════════════════════════════════════════════════════════════
// Workflow Configuration
// ═══════════════════════════════════════════════════════════════════════════

// Config holds paths and configuration for the proof pipeline
type Config struct {
	Risc0Dir    string // RISC Zero workspace directory
	CircomDir   string // Circom circuit directory
	CargoPath   string // Path to cargo binary (default: "cargo")
	ProverPath  string // Path to rapidsnark prover
	SnarkJSPath string // Path to snarkjs (default: "snarkjs")
}

// DefaultConfig returns default configuration
func DefaultConfig() *Config {
	pwd, _ := os.Getwd()
	return &Config{
		Risc0Dir:    filepath.Join(pwd, "risc0"),
		CircomDir:   filepath.Join(pwd, "circom"),
		CargoPath:   "cargo",
		ProverPath:  filepath.Join(pwd, "circom", "prover"),
		SnarkJSPath: "snarkjs",
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// RISC Zero Proof Data
// ═══════════════════════════════════════════════════════════════════════════

// RISC0ProofData contains the converted proof in gnark format
type RISC0ProofData struct {
	Proof        recursion.Proof[sw_bn254.G1Affine, sw_bn254.G2Affine]
	VerifyingKey recursion.VerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl]
	PublicInputs recursion.Witness[sw_bn254.ScalarField]
	Receipt      *ReceiptData
	Journal      *PublicJournal
}

// ═══════════════════════════════════════════════════════════════════════════
// Main Workflow Functions
// ═══════════════════════════════════════════════════════════════════════════

// GenerateAuctionProof runs the complete RISC Zero → Circom → gnark pipeline
func GenerateAuctionProof(scenarioFile string, cfg *Config) (*RISC0ProofData, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}

	// Step 1: Run RISC Zero to generate receipt
	fmt.Println("▸ Running RISC Zero zkVM...")
	if err := runRISC0(scenarioFile, cfg); err != nil {
		return nil, fmt.Errorf("RISC Zero execution failed: %w", err)
	}

	// Step 2: Parse receipt and journal
	receiptPath := filepath.Join(cfg.Risc0Dir, "risc0_receipt.json")
	journalPath := filepath.Join(cfg.Risc0Dir, "journal.json")

	receipt, err := ParseReceiptFile(receiptPath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse receipt: %w", err)
	}

	journal, err := ParseJournalFile(journalPath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse journal: %w", err)
	}

	fmt.Println("✓ RISC Zero proof generated")

	// Step 3: Run Circom proof generation
	fmt.Println("▸ Generating Circom proof...")
	if err := runCircomProver(cfg); err != nil {
		return nil, fmt.Errorf("Circom proof generation failed: %w", err)
	}

	// Step 4: Parse and convert to gnark format
	proofPath := filepath.Join(cfg.CircomDir, "circom_data", "proof.json")
	vkeyPath := filepath.Join(cfg.CircomDir, "circom_data", "vkey.json")
	publicPath := filepath.Join(cfg.CircomDir, "circom_data", "public_signals.json")

	proofData, err := ParseCircomProofData(proofPath, vkeyPath, publicPath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Circom proof: %w", err)
	}

	proofData.Receipt = receipt
	proofData.Journal = journal

	fmt.Println("✓ Proof pipeline complete")
	return proofData, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// RISC Zero Execution
// ═══════════════════════════════════════════════════════════════════════════

// runRISC0 executes the RISC Zero host program with the scenario file
func runRISC0(scenarioFile string, cfg *Config) error {
	// Copy scenario file to RISC Zero directory
	destPath := filepath.Join(cfg.Risc0Dir, "auction_scenario.json")

	scenarioData, err := os.ReadFile(scenarioFile)
	if err != nil {
		return fmt.Errorf("failed to read scenario file: %w", err)
	}

	if err := os.WriteFile(destPath, scenarioData, 0644); err != nil {
		return fmt.Errorf("failed to write scenario to RISC Zero dir: %w", err)
	}

	// Run cargo
	cmd := exec.Command(cfg.CargoPath, "run", "--release", "--", "auction_scenario.json")
	cmd.Dir = cfg.Risc0Dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cargo run failed: %w", err)
	}

	// Check output files exist
	requiredFiles := []string{
		filepath.Join(cfg.Risc0Dir, "input.json"),
		filepath.Join(cfg.Risc0Dir, "risc0_receipt.json"),
		filepath.Join(cfg.Risc0Dir, "journal.json"),
	}

	for _, file := range requiredFiles {
		if _, err := os.Stat(file); os.IsNotExist(err) {
			return fmt.Errorf("required file not generated: %s", file)
		}
	}

	// Copy input.json to circom directory
	inputData, err := os.ReadFile(filepath.Join(cfg.Risc0Dir, "input.json"))
	if err != nil {
		return fmt.Errorf("failed to read input.json: %w", err)
	}

	if err := os.WriteFile(filepath.Join(cfg.CircomDir, "input.json"), inputData, 0644); err != nil {
		return fmt.Errorf("failed to copy input.json to circom: %w", err)
	}

	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Circom Proof Generation
// ═══════════════════════════════════════════════════════════════════════════

// runCircomProver runs the Circom witness generation and proof creation
func runCircomProver(cfg *Config) error {
	circomDataDir := filepath.Join(cfg.CircomDir, "circom_data")
	if err := os.MkdirAll(circomDataDir, 0755); err != nil {
		return fmt.Errorf("failed to create circom_data: %w", err)
	}

	// Step 1: Generate witness using stark_verify circuit
	witnessPath := filepath.Join(cfg.CircomDir, "witness.wtns")
	starkVerifyPath := filepath.Join(cfg.CircomDir, "stark_verify")

	// Check if stark_verify executable exists
	if _, err := os.Stat(starkVerifyPath); os.IsNotExist(err) {
		return fmt.Errorf("stark_verify executable not found at %s", starkVerifyPath)
	}

	// Make it executable
	os.Chmod(starkVerifyPath, 0755)

	// Run: ./stark_verify input.json witness.wtns
	cmd := exec.Command(starkVerifyPath, "input.json", "witness.wtns")
	cmd.Dir = cfg.CircomDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("stark_verify failed: %w", err)
	}

	if _, err := os.Stat(witnessPath); os.IsNotExist(err) {
		return fmt.Errorf("witness.wtns not generated")
	}

	// Step 2: Generate proof using rapidsnark
	zkeyPath := filepath.Join(cfg.CircomDir, "stark_verify_final.zkey")
	proofPath := filepath.Join(cfg.CircomDir, "proof.json")
	publicPath := filepath.Join(cfg.CircomDir, "public.json")

	if _, err := os.Stat(cfg.ProverPath); os.IsNotExist(err) {
		return fmt.Errorf("prover (rapidsnark) not found at %s", cfg.ProverPath)
	}
	if _, err := os.Stat(zkeyPath); os.IsNotExist(err) {
		return fmt.Errorf("zkey file not found at %s", zkeyPath)
	}

	os.Chmod(cfg.ProverPath, 0755)

	// Run: ./prover stark_verify_final.zkey witness.wtns proof.json public.json
	cmd = exec.Command(cfg.ProverPath, "stark_verify_final.zkey", "witness.wtns", "proof.json", "public.json")
	cmd.Dir = cfg.CircomDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("prover failed: %w", err)
	}

	// Step 3: Export verification key using snarkjs
	vkeyPath := filepath.Join(cfg.CircomDir, "vkey.json")

	cmd = exec.Command(cfg.SnarkJSPath, "zkey", "export", "verificationkey", "stark_verify_final.zkey", "vkey.json")
	cmd.Dir = cfg.CircomDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("snarkjs vkey export failed: %w", err)
	}

	// Step 4: Copy files to circom_data
	filesToCopy := map[string]string{
		proofPath:  filepath.Join(circomDataDir, "proof.json"),
		publicPath: filepath.Join(circomDataDir, "public_signals.json"),
		vkeyPath:   filepath.Join(circomDataDir, "vkey.json"),
	}

	for src, dst := range filesToCopy {
		data, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", src, err)
		}
		if err := os.WriteFile(dst, data, 0644); err != nil {
			return fmt.Errorf("failed to write %s: %w", dst, err)
		}
	}

	return nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Circom Proof Parsing
// ═══════════════════════════════════════════════════════════════════════════

// trimNullBytes removes trailing null bytes from data.
// Rapidsnark and some Circom tools pad JSON output with null bytes,
// which causes "invalid character '\x00'" errors in JSON parsers.
func trimNullBytes(data []byte) []byte {
	// Find the last non-null byte
	end := len(data)
	for end > 0 && data[end-1] == 0 {
		end--
	}
	return data[:end]
}

// ParseCircomProofData parses Circom proof files and converts to gnark format
func ParseCircomProofData(proofPath, vkeyPath, publicSignalsPath string) (*RISC0ProofData, error) {
	// Read files
	proofData, err := os.ReadFile(proofPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read proof.json: %w", err)
	}

	vkeyData, err := os.ReadFile(vkeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read vkey.json: %w", err)
	}

	publicSignalsData, err := os.ReadFile(publicSignalsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read public_signals.json: %w", err)
	}

	// Rapidsnark and Circom tools often pad JSON files with null bytes
	// Strip null bytes before parsing to avoid "invalid character '\x00'" errors
	proofData = trimNullBytes(proofData)
	vkeyData = trimNullBytes(vkeyData)
	publicSignalsData = trimNullBytes(publicSignalsData)

	// Parse JSON structures
	var circomProof CircomProof
	if err := json.Unmarshal(proofData, &circomProof); err != nil {
		return nil, fmt.Errorf("failed to parse proof JSON: %w", err)
	}

	var circomVk CircomVerificationKey
	if err := json.Unmarshal(vkeyData, &circomVk); err != nil {
		return nil, fmt.Errorf("failed to parse vkey JSON: %w", err)
	}

	var publicSignals []string
	if err := json.Unmarshal(publicSignalsData, &publicSignals); err != nil {
		return nil, fmt.Errorf("failed to parse public signals JSON: %w", err)
	}

	// Convert to gnark recursion format
	recursionData, err := convertCircomToGnarkRecursion(&circomVk, &circomProof, publicSignals)
	if err != nil {
		return nil, fmt.Errorf("failed to convert to gnark format: %w", err)
	}

	return recursionData, nil
}

// convertCircomToGnarkRecursion converts Circom proof data to gnark recursion format
func convertCircomToGnarkRecursion(circomVk *CircomVerificationKey, circomProof *CircomProof, publicSignals []string) (*RISC0ProofData, error) {
	// Convert public signals to emulated elements first
	publicInputElements := make([]emulated.Element[sw_bn254.ScalarField], len(publicSignals))
	for i, signal := range publicSignals {
		// Convert string to big.Int then to emulated element
		bigIntValue := new(big.Int)
		_, ok := bigIntValue.SetString(signal, 10)
		if !ok {
			return nil, fmt.Errorf("failed to parse public signal %d: %s", i, signal)
		}
		publicInputElements[i] = emulated.ValueOf[sw_bn254.ScalarField](bigIntValue)
	}

	// Convert proof to gnark format
	gnarkProof, err := ConvertProof(circomProof)
	if err != nil {
		return nil, fmt.Errorf("failed to convert proof: %w", err)
	}

	// Convert verification key to gnark format
	gnarkVk, err := ConvertVerificationKey(circomVk)
	if err != nil {
		return nil, fmt.Errorf("failed to convert verification key: %w", err)
	}

	// Convert to recursion format
	recursionProof, err := recursion.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](gnarkProof)
	if err != nil {
		return nil, fmt.Errorf("failed to convert to recursion proof: %w", err)
	}

	recursionVk, err := recursion.ValueOfVerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](gnarkVk)
	if err != nil {
		return nil, fmt.Errorf("failed to convert to recursion vkey: %w", err)
	}

	// Create the recursion data structure
	recursionData := &RISC0ProofData{
		Proof:        recursionProof,
		VerifyingKey: recursionVk,
		PublicInputs: recursion.Witness[sw_bn254.ScalarField]{
			Public: publicInputElements,
		},
	}

	return recursionData, nil
}
