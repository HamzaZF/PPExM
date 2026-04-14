// Package main implements circuit performance benchmarking.
//
// This file provides comprehensive performance measurement and reporting
// for all circuit operations: compilation, proving, and verification.
package internal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// ═══════════════════════════════════════════════════════════════════════════
// Benchmark Data Structures
// ═══════════════════════════════════════════════════════════════════════════

// CircuitBenchmark contains performance metrics for a single circuit.
type CircuitBenchmark struct {
	CircuitType        string `json:"circuit_type"`         // "transaction", "registration", "exchange", "batched_tx"
	Curve              string `json:"curve"`                // "BN254", "BLS12_381", "BW6_761", etc.
	Constraints        int    `json:"constraints"`          // Number of R1CS constraints
	CompileTime        string `json:"compile_time"`         // e.g., "5.2s" (empty if loaded from cache)
	SetupTime          string `json:"setup_time"`           // e.g., "12.3s" (empty if loaded from cache)
	ProvingTime        string `json:"proving_time"`         // Average proving time (e.g., "0.9s")
	VerificationTime   string `json:"verification_time"`    // Average verification time (e.g., "0.007s")
	ProofSize          int    `json:"proof_size_bytes"`     // Size of proof in bytes
	ProvingKeySize     int64  `json:"proving_key_size_bytes"`
	VerifyingKeySize   int64  `json:"verifying_key_size_bytes"`
	ConstraintSystemSize int64 `json:"constraint_system_size_bytes"`
	NumParticipants    int    `json:"num_participants,omitempty"` // For dynamic circuits
	NumProofsGenerated int    `json:"num_proofs_generated"`       // How many proofs were generated
	NumProofsVerified  int    `json:"num_proofs_verified"`        // How many proofs were verified
	LoadedFromCache    bool   `json:"loaded_from_cache"`          // Whether circuit was cached
}

// BenchmarkReport contains complete performance data for a protocol run.
type BenchmarkReport struct {
	RunID        string             `json:"run_id"`         // Unique identifier for this run
	Timestamp    string             `json:"timestamp"`      // ISO 8601 timestamp
	TotalRunTime string             `json:"total_run_time"` // Total execution time (e.g., "45.2s")
	Curve        string             `json:"curve"`          // Curve used (always BW6-761)
	Circuits     []CircuitBenchmark `json:"circuits"`       // Per-circuit metrics
	SystemInfo   SystemInfo         `json:"system_info"`    // Hardware/OS info
	ScenarioFile string             `json:"scenario_file"`  // Which scenario was run
}

// SystemInfo captures hardware and environment details.
type SystemInfo struct {
	OS           string `json:"os"`             // Operating system
	Arch         string `json:"arch"`           // CPU architecture
	NumCPU       int    `json:"num_cpu"`        // Number of logical CPUs
	GoVersion    string `json:"go_version"`     // Go version
	GnarkVersion string `json:"gnark_version"`  // gnark library version (if available)
}

// ═══════════════════════════════════════════════════════════════════════════
// Benchmark Collector (Global State)
// ═══════════════════════════════════════════════════════════════════════════

// BenchmarkCollector aggregates performance measurements during protocol execution.
type BenchmarkCollector struct {
	StartTime    time.Time
	Circuits     map[string]*CircuitBenchmark // Key: circuit_type
	ScenarioFile string
}

// NewBenchmarkCollector creates a new benchmark collector.
func NewBenchmarkCollector(scenarioFile string) *BenchmarkCollector {
	return &BenchmarkCollector{
		StartTime:    time.Now(),
		Circuits:     make(map[string]*CircuitBenchmark),
		ScenarioFile: scenarioFile,
	}
}

// RecordCircuitCompilation records circuit compilation metrics.
func (bc *BenchmarkCollector) RecordCircuitCompilation(
	circuitType string,
	constraints int,
	compileTime time.Duration,
	setupTime time.Duration,
	pkSize, vkSize, ccsSize int64,
	numParticipants int,
	loadedFromCache bool,
) {
	key := circuitType

	benchmark := &CircuitBenchmark{
		CircuitType:          circuitType,
		Curve:                "BW6_761",
		Constraints:          constraints,
		CompileTime:          formatDuration(compileTime),
		SetupTime:            formatDuration(setupTime),
		ProvingKeySize:       pkSize,
		VerifyingKeySize:     vkSize,
		ConstraintSystemSize: ccsSize,
		NumParticipants:      numParticipants,
		LoadedFromCache:      loadedFromCache,
	}

	bc.Circuits[key] = benchmark
}

// RecordProving records proving time for a circuit.
func (bc *BenchmarkCollector) RecordProving(circuitType string, duration time.Duration, proofSize int) {
	key := circuitType

	if benchmark, exists := bc.Circuits[key]; exists {
		// Update or average if multiple proofs
		if benchmark.NumProofsGenerated == 0 {
			benchmark.ProvingTime = formatDuration(duration)
			benchmark.ProofSize = proofSize
			benchmark.NumProofsGenerated = 1
		} else {
			// Calculate running average
			oldDuration := parseDuration(benchmark.ProvingTime)
			avgDuration := (oldDuration*time.Duration(benchmark.NumProofsGenerated) + duration) / time.Duration(benchmark.NumProofsGenerated+1)
			benchmark.ProvingTime = formatDuration(avgDuration)
			benchmark.NumProofsGenerated++
		}
	}
}

// RecordVerification records verification time for a circuit.
func (bc *BenchmarkCollector) RecordVerification(circuitType string, duration time.Duration) {
	key := circuitType

	if benchmark, exists := bc.Circuits[key]; exists {
		// Update or average if multiple verifications
		if benchmark.NumProofsVerified == 0 {
			benchmark.VerificationTime = formatDuration(duration)
			benchmark.NumProofsVerified = 1
		} else {
			// Calculate running average
			oldDuration := parseDuration(benchmark.VerificationTime)
			avgDuration := (oldDuration*time.Duration(benchmark.NumProofsVerified) + duration) / time.Duration(benchmark.NumProofsVerified+1)
			benchmark.VerificationTime = formatDuration(avgDuration)
			benchmark.NumProofsVerified++
		}
	}
}

// GenerateReport creates a final benchmark report.
func (bc *BenchmarkCollector) GenerateReport() *BenchmarkReport {
	// Convert map to slice
	circuitSlice := make([]CircuitBenchmark, 0, len(bc.Circuits))
	for _, benchmark := range bc.Circuits {
		circuitSlice = append(circuitSlice, *benchmark)
	}

	totalRunTime := time.Since(bc.StartTime)

	return &BenchmarkReport{
		RunID:        generateRunID(),
		Timestamp:    time.Now().UTC().Format(time.RFC3339),
		TotalRunTime: formatDuration(totalRunTime),
		Curve:        "BW6_761",
		Circuits:     circuitSlice,
		SystemInfo:   collectSystemInfo(),
		ScenarioFile: bc.ScenarioFile,
	}
}

// SaveReport saves the benchmark report to disk.
func (bc *BenchmarkCollector) SaveReport(outputDir string) (string, error) {
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create benchmarks directory: %w", err)
	}

	report := bc.GenerateReport()

	// Generate filename with timestamp
	timestamp := time.Now().Format("2006-01-02_150405")
	filename := fmt.Sprintf("%s_BW6761_N%d.json", timestamp, getNumParticipants(bc.Circuits))
	fullPath := filepath.Join(outputDir, filename)

	// Marshal to pretty JSON
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal benchmark report: %w", err)
	}

	if err := os.WriteFile(fullPath, data, 0644); err != nil {
		return "", fmt.Errorf("failed to write benchmark report: %w", err)
	}

	// Update latest.json symlink
	latestPath := filepath.Join(outputDir, "latest.json")
	os.Remove(latestPath) // Remove old symlink if exists
	os.Symlink(filename, latestPath)

	return fullPath, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Utility Functions
// ═══════════════════════════════════════════════════════════════════════════

// formatDuration formats a time.Duration as a string (e.g., "5.2s", "150ms").
// Uses time.Duration.String() for human-readable, parseable format.
func formatDuration(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return d.String()
}

// parseDuration parses a duration string back to time.Duration.
func parseDuration(s string) time.Duration {
	if s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0
	}
	return d
}

// collectSystemInfo gathers system information for reproducibility.
func collectSystemInfo() SystemInfo {
	return SystemInfo{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		NumCPU:       runtime.NumCPU(),
		GoVersion:    runtime.Version(),
		GnarkVersion: "v0.11.0", // Update this based on go.mod
	}
}

// generateRunID creates a unique identifier for this benchmark run.
func generateRunID() string {
	return time.Now().Format("20060102-150405")
}

// getNumParticipants extracts the number of participants from circuit benchmarks.
func getNumParticipants(circuits map[string]*CircuitBenchmark) int {
	for _, benchmark := range circuits {
		if benchmark.NumParticipants > 0 {
			return benchmark.NumParticipants
		}
	}
	return 0
}

// getFileSize returns the size of a file in bytes.
func getFileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}
