// conversion.go handles conversion between Circom and gnark proof formats
package risc0_go

import (
	"fmt"
	"math/big"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
)

// CircomProof represents a Groth16 proof from snarkjs
type CircomProof struct {
	PiA      []string   `json:"pi_a"`     // G1 point [x, y, z]
	PiB      [][]string `json:"pi_b"`     // G2 point [[x0, x1], [y0, y1], [z0, z1]]
	PiC      []string   `json:"pi_c"`     // G1 point [x, y, z]
	Protocol string     `json:"protocol"` // "groth16"
}

// CircomVerificationKey represents a verification key from snarkjs
type CircomVerificationKey struct {
	Protocol      string       `json:"protocol"`        // "groth16"
	Curve         string       `json:"curve"`           // "bn128"
	NPublic       int          `json:"nPublic"`         // Number of public inputs
	VkAlpha1      []string     `json:"vk_alpha_1"`      // G1 point
	VkBeta2       [][]string   `json:"vk_beta_2"`       // G2 point
	VkGamma2      [][]string   `json:"vk_gamma_2"`      // G2 point
	VkDelta2      [][]string   `json:"vk_delta_2"`      // G2 point
	IC            [][]string   `json:"IC"`              // Array of G1 points
	VkAlphabeta12 [][][]string `json:"vk_alphabeta_12"` // GT element (pairing result)
}

// ConvertProof converts a CircomProof to gnark Groth16 proof format
func ConvertProof(circomProof *CircomProof) (*groth16_bn254.Proof, error) {
	// Parse PiA (G1 point)
	arG1, err := stringToG1(circomProof.PiA)
	if err != nil {
		return nil, fmt.Errorf("failed to convert PiA: %w", err)
	}

	// Parse PiC (G1 point)
	krsG1, err := stringToG1(circomProof.PiC)
	if err != nil {
		return nil, fmt.Errorf("failed to convert PiC: %w", err)
	}

	// Parse PiB (G2 point)
	bsG2, err := stringToG2(circomProof.PiB)
	if err != nil {
		return nil, fmt.Errorf("failed to convert PiB: %w", err)
	}

	// Construct gnark proof
	return &groth16_bn254.Proof{
		Ar:  *arG1,
		Krs: *krsG1,
		Bs:  *bsG2,
	}, nil
}

// ConvertVerificationKey converts CircomVerificationKey to gnark format
func ConvertVerificationKey(circomVk *CircomVerificationKey) (*groth16_bn254.VerifyingKey, error) {
	// Parse G1 points
	alphaG1, err := stringToG1(circomVk.VkAlpha1)
	if err != nil {
		return nil, fmt.Errorf("failed to convert VkAlpha1: %w", err)
	}

	// Parse G2 points
	betaG2, err := stringToG2(circomVk.VkBeta2)
	if err != nil {
		return nil, fmt.Errorf("failed to convert VkBeta2: %w", err)
	}

	gammaG2, err := stringToG2(circomVk.VkGamma2)
	if err != nil {
		return nil, fmt.Errorf("failed to convert VkGamma2: %w", err)
	}

	deltaG2, err := stringToG2(circomVk.VkDelta2)
	if err != nil {
		return nil, fmt.Errorf("failed to convert VkDelta2: %w", err)
	}

	// Parse IC (array of G1 points for public inputs)
	numIC := len(circomVk.IC)
	G1K := make([]curve.G1Affine, numIC)
	for i, icPoint := range circomVk.IC {
		icG1, err := stringToG1(icPoint)
		if err != nil {
			return nil, fmt.Errorf("failed to convert IC[%d]: %w", i, err)
		}
		G1K[i] = *icG1
	}

	// Construct gnark verification key
	vk := &groth16_bn254.VerifyingKey{}
	vk.G1.Alpha = *alphaG1
	vk.G1.K = G1K
	vk.G2.Beta = *betaG2
	vk.G2.Gamma = *gammaG2
	vk.G2.Delta = *deltaG2

	// Precompute pairing values
	if err := vk.Precompute(); err != nil {
		return nil, fmt.Errorf("failed to precompute vkey: %w", err)
	}

	return vk, nil
}

// ═══════════════════════════════════════════════════════════════════════════
// Elliptic Curve Point Parsing
// ═══════════════════════════════════════════════════════════════════════════

// stringToG1 converts Circom G1 point [x, y, z] to gnark G1Affine
func stringToG1(point []string) (*curve.G1Affine, error) {
	if len(point) != 3 {
		return nil, fmt.Errorf("G1 point must have 3 coordinates, got %d", len(point))
	}

	// Parse X coordinate
	xBig, err := stringToBigInt(point[0])
	if err != nil {
		return nil, fmt.Errorf("failed to parse X: %w", err)
	}

	// Parse Y coordinate
	yBig, err := stringToBigInt(point[1])
	if err != nil {
		return nil, fmt.Errorf("failed to parse Y: %w", err)
	}

	// Check Z coordinate (must be "1" for affine coordinates)
	if point[2] != "1" {
		return nil, fmt.Errorf("expected Z=1 for affine coordinates, got %s", point[2])
	}

	// Create G1 point
	var x, y fp.Element
	x.SetBigInt(xBig)
	y.SetBigInt(yBig)

	g1Point := &curve.G1Affine{X: x, Y: y}

	// Verify point is on curve
	if !g1Point.IsOnCurve() {
		return nil, fmt.Errorf("point not on G1 curve")
	}

	return g1Point, nil
}

// stringToG2 converts Circom G2 point [[x0, x1], [y0, y1], [z0, z1]] to gnark G2Affine
func stringToG2(point [][]string) (*curve.G2Affine, error) {
	if len(point) != 3 {
		return nil, fmt.Errorf("G2 point must have 3 coordinate pairs, got %d", len(point))
	}

	// Validate coordinate pair lengths
	for i, coord := range point {
		if len(coord) != 2 {
			return nil, fmt.Errorf("coordinate pair %d must have 2 elements, got %d", i, len(coord))
		}
	}

	// Parse X coordinates (Fp2 element)
	x0Big, err := stringToBigInt(point[0][0])
	if err != nil {
		return nil, fmt.Errorf("failed to parse X.A0: %w", err)
	}
	x1Big, err := stringToBigInt(point[0][1])
	if err != nil {
		return nil, fmt.Errorf("failed to parse X.A1: %w", err)
	}

	// Parse Y coordinates (Fp2 element)
	y0Big, err := stringToBigInt(point[1][0])
	if err != nil {
		return nil, fmt.Errorf("failed to parse Y.A0: %w", err)
	}
	y1Big, err := stringToBigInt(point[1][1])
	if err != nil {
		return nil, fmt.Errorf("failed to parse Y.A1: %w", err)
	}

	// Check Z coordinates (must be ["1", "0"] for affine)
	if point[2][0] != "1" || point[2][1] != "0" {
		return nil, fmt.Errorf("expected Z=['1','0'], got ['%s','%s']", point[2][0], point[2][1])
	}

	// Create G2 point using Fp2 structure
	var x, y curve.E2
	x.A0.SetBigInt(x0Big)
	x.A1.SetBigInt(x1Big)
	y.A0.SetBigInt(y0Big)
	y.A1.SetBigInt(y1Big)

	g2Point := &curve.G2Affine{X: x, Y: y}

	// Verify point is on curve
	if !g2Point.IsOnCurve() {
		return nil, fmt.Errorf("point not on G2 curve")
	}

	return g2Point, nil
}

// stringToBigInt parses a decimal string to big.Int
func stringToBigInt(s string) (*big.Int, error) {
	bi := new(big.Int)
	_, ok := bi.SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("invalid big integer: %s", s)
	}
	return bi, nil
}
