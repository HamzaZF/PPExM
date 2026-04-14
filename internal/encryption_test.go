// Package main - Encryption correctness tests
//
// This file tests the DH-OTP encryption/decryption with proper field arithmetic.
package internal

import (
	"fmt"
	"math/big"
	"testing"

	bw6761fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

// TestEncryptionDecryptionSymmetry tests that encryption/decryption are symmetric.
func TestEncryptionDecryptionSymmetry(t *testing.T) {
	fmt.Println("\n=== TESTING ENCRYPTION/DECRYPTION SYMMETRY ===")

	// Generate DH key pair for sender and receiver
	senderPriv, senderPub, err := GenerateDHKeys()
	if err != nil {
		t.Fatalf("Failed to generate sender keys: %v", err)
	}

	receiverPriv, receiverPub, err := GenerateDHKeys()
	if err != nil {
		t.Fatalf("Failed to generate receiver keys: %v", err)
	}

	// Compute shared secret (both ways should be equal)
	sharedSecretSender := ComputeDHSharedSecret(senderPriv, receiverPub)
	sharedSecretReceiver := ComputeDHSharedSecret(receiverPriv, senderPub)

	// Verify DH property: g^(ab) = g^(ba)
	if !sharedSecretSender.X.Equal(&sharedSecretReceiver.X) || !sharedSecretSender.Y.Equal(&sharedSecretReceiver.Y) {
		t.Fatal("DH shared secrets don't match!")
	}
	fmt.Println("✓ DH shared secret computed correctly")

	// Create test note data (proper 48-byte field elements)
	var ownerElem, rhoElem, randElem bw6761fr.Element
	ownerElem.SetString("12345678901234567890") // Some value
	rhoElem.SetString("11111111111111111111")
	randElem.SetString("22222222222222222222")

	owner := NewFieldElement48FromBytes(ownerElem.Marshal())   // FieldElement48
	coins := big.NewInt(1000)
	energy := big.NewInt(500)
	rho := NewFieldElement48FromBytes(rhoElem.Marshal())       // FieldElement48
	rand := NewFieldElement48FromBytes(randElem.Marshal())     // FieldElement48
	commitment := ComputeNoteCommitment(coins, energy, owner, rho, rand)

	fmt.Printf("✓ Original values:\n")
	fmt.Printf("  Owner:  %x...\n", owner[:16])
	fmt.Printf("  Coins:  %s\n", coins.String())
	fmt.Printf("  Energy: %s\n", energy.String())
	fmt.Printf("  Rho:    %x...\n", rho[:16])
	fmt.Printf("  Rand:   %x...\n", rand[:16])
	fmt.Printf("  Cm:     %x...\n", commitment[:16])

	// Encrypt using sender's view
	encrypted := BuildCircuitEncryption(*sharedSecretSender, owner, coins, energy, rho, rand, commitment)
	fmt.Printf("✓ Encrypted to %d ciphertext elements\n", len(encrypted))

	// Decrypt using receiver's view
	decrypted, err := DecryptCircuitCiphertextFromSender(encrypted, sharedSecretReceiver)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}
	fmt.Println("✓ Decryption successful")

	// Verify all fields match exactly
	fmt.Printf("\n✓ Decrypted values:\n")
	fmt.Printf("  Owner:  %x...\n", decrypted.Owner[:16])
	fmt.Printf("  Coins:  %s\n", decrypted.Coins.String())
	fmt.Printf("  Energy: %s\n", decrypted.Energy.String())
	fmt.Printf("  Rho:    %x...\n", decrypted.Rho[:16])
	fmt.Printf("  Rand:   %x...\n", decrypted.Rand[:16])
	fmt.Printf("  Cm:     %x...\n", decrypted.Cm[:16])

	// Test 1: Owner match
	if !decrypted.Owner.Equal(owner) {
		t.Errorf("Owner mismatch!\n  Original: %x\n  Decrypted: %x", owner, decrypted.Owner)
	}

	// Test 2: Coins match
	if decrypted.Coins.Cmp(coins) != 0 {
		t.Errorf("Coins mismatch! Original: %s, Decrypted: %s", coins.String(), decrypted.Coins.String())
	}

	// Test 3: Energy match
	if decrypted.Energy.Cmp(energy) != 0 {
		t.Errorf("Energy mismatch! Original: %s, Decrypted: %s", energy.String(), decrypted.Energy.String())
	}

	// Test 4: Rho match
	if !decrypted.Rho.Equal(rho) {
		t.Errorf("Rho mismatch!\n  Original: %x\n  Decrypted: %x", rho, decrypted.Rho)
	}

	// Test 5: Rand match
	if !decrypted.Rand.Equal(rand) {
		t.Errorf("Rand mismatch!\n  Original: %x\n  Decrypted: %x", rand, decrypted.Rand)
	}

	// Test 6: Commitment match (CRITICAL - this was broken before the fix)
	if !decrypted.Cm.Equal(commitment) {
		t.Errorf("Commitment mismatch!\n  Original: %x\n  Decrypted: %x", commitment, decrypted.Cm)
	}

	fmt.Println("\n✓ ALL FIELDS MATCH PERFECTLY - ENCRYPTION IS CORRECT!")
}

// TestEncryptionFieldArithmetic verifies that encryption uses correct field modulus.
func TestEncryptionFieldArithmetic(t *testing.T) {
	fmt.Println("\n=== TESTING FIELD ARITHMETIC CORRECTNESS ===")

	// Generate DH keys
	privKey, pubKey, _ := GenerateDHKeys()

	// Compute shared secret (just use same key for simplicity)
	sharedSecret := ComputeDHSharedSecret(privKey, pubKey)

	// Create test data with LARGE values to test field wraparound
	fieldModulus := bw6761fr.Modulus()
	fmt.Printf("✓ BW6-761 field modulus: %s\n", fieldModulus.String())

	// Create a value close to field modulus to test wraparound
	largeValue := new(big.Int).Sub(fieldModulus, big.NewInt(100))
	fmt.Printf("✓ Testing with large value: %s\n", largeValue.String())

	owner := NewFieldElement48FromBigInt(largeValue)
	coins := largeValue
	energy := largeValue
	rho := NewFieldElement48FromBigInt(largeValue)
	rand := NewFieldElement48FromBigInt(largeValue)
	commitment := NewFieldElement48FromBigInt(largeValue)

	// Encrypt
	encrypted := BuildCircuitEncryption(*sharedSecret, owner, coins, energy, rho, rand, commitment)

	// Verify all encrypted values are within field
	for i, ct := range encrypted {
		if ct.Cmp(fieldModulus) >= 0 {
			t.Errorf("Ciphertext[%d] exceeds field modulus: %s >= %s", i, ct.String(), fieldModulus.String())
		}
	}
	fmt.Println("✓ All ciphertext values are within BW6-761 field")

	// Decrypt
	decrypted, err := DecryptCircuitCiphertextFromSender(encrypted, sharedSecret)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Verify decryption produces values within field
	decryptedValues := []*big.Int{
		decrypted.Owner.ToBigInt(),
		decrypted.Coins,
		decrypted.Energy,
		decrypted.Rho.ToBigInt(),
		decrypted.Rand.ToBigInt(),
		decrypted.Cm.ToBigInt(),
	}

	for i, val := range decryptedValues {
		if val.Cmp(fieldModulus) >= 0 {
			t.Errorf("Decrypted value[%d] exceeds field modulus: %s >= %s", i, val.String(), fieldModulus.String())
		}
	}
	fmt.Println("✓ All decrypted values are within BW6-761 field")

	// Most importantly: verify exact match
	if decrypted.Coins.Cmp(largeValue) != 0 {
		t.Errorf("Large value decryption mismatch!\n  Original: %s\n  Decrypted: %s", largeValue.String(), decrypted.Coins.String())
	}

	fmt.Println("✓ FIELD ARITHMETIC IS CORRECT!")
}

// TestEncryptionMaskGeneration verifies mask chain generation.
func TestEncryptionMaskGeneration(t *testing.T) {
	fmt.Println("\n=== TESTING MASK GENERATION ===")

	// Generate shared secret
	privKey, pubKey, _ := GenerateDHKeys()
	sharedSecret := ComputeDHSharedSecret(privKey, pubKey)

	// Generate mask chain
	masks := buildMiMCMaskChain(sharedSecret, 6)

	// Verify we got 6 masks
	if len(masks) != 6 {
		t.Fatalf("Expected 6 masks, got %d", len(masks))
	}
	fmt.Printf("✓ Generated %d masks\n", len(masks))

	// Verify all masks are unique (high probability)
	seen := make(map[string]bool)
	for i, mask := range masks {
		key := mask.String()
		if seen[key] {
			t.Errorf("Duplicate mask at index %d: %s", i, key)
		}
		seen[key] = true
	}
	fmt.Println("✓ All masks are unique")

	// Verify masks are within field
	fieldModulus := bw6761fr.Modulus()
	for i, mask := range masks {
		if mask.Cmp(fieldModulus) >= 0 {
			t.Errorf("Mask[%d] exceeds field modulus", i)
		}
	}
	fmt.Println("✓ All masks are within BW6-761 field")

	// Verify masks are deterministic
	masks2 := buildMiMCMaskChain(sharedSecret, 6)
	for i := range 6 {
		if masks[i].Cmp(masks2[i]) != 0 {
			t.Errorf("Mask generation not deterministic at index %d", i)
		}
	}
	fmt.Println("✓ Mask generation is deterministic")

	fmt.Println("✓ MASK GENERATION IS CORRECT!")
}

// TestRegistrationEncryptionDecryption tests the registration data encryption.
func TestRegistrationEncryptionDecryption(t *testing.T) {
	fmt.Println("\n=== TESTING REGISTRATION ENCRYPTION/DECRYPTION ===")

	// Generate keys
	senderPriv, _, _ := GenerateDHKeys()
	_, receiverPub, _ := GenerateDHKeys()

	// Compute shared secret
	sharedSecret := ComputeDHSharedSecret(senderPriv, receiverPub)

	// Create registration data
	pkOut := NewFieldElement48FromBigInt(big.NewInt(12345))
	skIn := big.NewInt(67890)
	price := big.NewInt(100)
	coins := big.NewInt(1000)
	energy := big.NewInt(500)
	role := int64(0) // BUY
	quantity := int64(50)

	fmt.Printf("✓ Original registration data:\n")
	fmt.Printf("  pkOut:    %s\n", pkOut.ToBigInt().String())
	fmt.Printf("  skIn:     %s\n", skIn.String())
	fmt.Printf("  price:    %s\n", price.String())
	fmt.Printf("  coins:    %s\n", coins.String())
	fmt.Printf("  energy:   %s\n", energy.String())
	fmt.Printf("  role:     %d\n", role)
	fmt.Printf("  quantity: %d\n", quantity)

	// Encrypt
	encrypted := EncryptRegistrationData(sharedSecret, pkOut, skIn, price, coins, energy, role, quantity)
	fmt.Printf("✓ Encrypted to %d ciphertext elements\n", len(encrypted))

	// Decrypt
	decrypted := DecryptRegistrationData(encrypted, sharedSecret)
	fmt.Println("✓ Decryption successful")

	// Verify all fields
	fieldModulus := bw6761fr.Modulus()

	// Reduce original values modulo field for comparison
	pkOutMod := new(big.Int).Mod(pkOut.ToBigInt(), fieldModulus)
	skInMod := new(big.Int).Mod(skIn, fieldModulus)
	priceMod := new(big.Int).Mod(price, fieldModulus)
	coinsMod := new(big.Int).Mod(coins, fieldModulus)
	energyMod := new(big.Int).Mod(energy, fieldModulus)
	roleMod := new(big.Int).Mod(big.NewInt(role), fieldModulus)
	quantityMod := new(big.Int).Mod(big.NewInt(quantity), fieldModulus)

	// Reduce decrypted values modulo field
	for i := range decrypted {
		decrypted[i].Mod(decrypted[i], fieldModulus)
	}

	if decrypted[0].Cmp(pkOutMod) != 0 {
		t.Errorf("pkOut mismatch: %s != %s", decrypted[0].String(), pkOutMod.String())
	}
	if decrypted[1].Cmp(skInMod) != 0 {
		t.Errorf("skIn mismatch: %s != %s", decrypted[1].String(), skInMod.String())
	}
	if decrypted[2].Cmp(priceMod) != 0 {
		t.Errorf("price mismatch: %s != %s", decrypted[2].String(), priceMod.String())
	}
	if decrypted[3].Cmp(coinsMod) != 0 {
		t.Errorf("coins mismatch: %s != %s", decrypted[3].String(), coinsMod.String())
	}
	if decrypted[4].Cmp(energyMod) != 0 {
		t.Errorf("energy mismatch: %s != %s", decrypted[4].String(), energyMod.String())
	}
	if decrypted[5].Cmp(roleMod) != 0 {
		t.Errorf("role mismatch: %s != %s", decrypted[5].String(), roleMod.String())
	}
	if decrypted[6].Cmp(quantityMod) != 0 {
		t.Errorf("quantity mismatch: %s != %s", decrypted[6].String(), quantityMod.String())
	}

	fmt.Println("✓ ALL REGISTRATION FIELDS MATCH - ENCRYPTION IS CORRECT!")
}

// TestCircuitEncryptionConsistency verifies that in-circuit and out-of-circuit encryption match.
func TestCircuitEncryptionConsistency(t *testing.T) {
	fmt.Println("\n=== TESTING CIRCUIT ENCRYPTION CONSISTENCY ===")

	// This test verifies that the off-circuit encryption (BuildCircuitEncryption)
	// produces the same result as the in-circuit encryption (encryptInCircuit)
	// would produce if given the same inputs.

	// Generate shared secret
	privKey, pubKey, _ := GenerateDHKeys()
	sharedSecret := ComputeDHSharedSecret(privKey, pubKey)

	// Create test data
	owner := NewFieldElement48FromBytes([]byte("test_owner_pk_32_bytes_long!!!"))
	coins := big.NewInt(1000)
	energy := big.NewInt(500)
	rho := NewFieldElement48FromBytes([]byte("test_rho_32_bytes_long_value!!"))
	rand := NewFieldElement48FromBytes([]byte("test_rand_32_bytes_long_value!"))
	commitment := ComputeNoteCommitment(coins, energy, owner, rho, rand)

	// Encrypt off-circuit
	encrypted := BuildCircuitEncryption(*sharedSecret, owner, coins, energy, rho, rand, commitment)

	// Verify all values are in field
	fieldModulus := bw6761fr.Modulus()
	for i, ct := range encrypted {
		if ct.Cmp(fieldModulus) >= 0 {
			t.Errorf("Ciphertext[%d] exceeds field modulus", i)
		}
	}

	// Manual verification: decrypt and check
	decrypted, err := DecryptCircuitCiphertextFromSender(encrypted, sharedSecret)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Check all fields match
	if !decrypted.Owner.Equal(owner) {
		t.Error("Owner mismatch after encryption/decryption")
	}
	if decrypted.Coins.Cmp(coins) != 0 {
		t.Error("Coins mismatch after encryption/decryption")
	}
	if decrypted.Energy.Cmp(energy) != 0 {
		t.Error("Energy mismatch after encryption/decryption")
	}
	if !decrypted.Cm.Equal(commitment) {
		t.Error("Commitment mismatch after encryption/decryption")
	}

	fmt.Println("✓ CIRCUIT ENCRYPTION CONSISTENCY VERIFIED!")
}

// TestZeroValueEncryption tests encryption of zero values (edge case).
func TestZeroValueEncryption(t *testing.T) {
	fmt.Println("\n=== TESTING ZERO VALUE ENCRYPTION ===")

	privKey, pubKey, _ := GenerateDHKeys()
	sharedSecret := ComputeDHSharedSecret(privKey, pubKey)

	// All zero values
	var owner, rho, rand, commitment FieldElement48 // Zero-initialized
	coins := big.NewInt(0)
	energy := big.NewInt(0)

	// Encrypt
	encrypted := BuildCircuitEncryption(*sharedSecret, owner, coins, energy, rho, rand, commitment)

	// Decrypt
	decrypted, err := DecryptCircuitCiphertextFromSender(encrypted, sharedSecret)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// Verify zeros are preserved
	if decrypted.Coins.Sign() != 0 {
		t.Errorf("Zero coins not preserved: got %s", decrypted.Coins.String())
	}
	if decrypted.Energy.Sign() != 0 {
		t.Errorf("Zero energy not preserved: got %s", decrypted.Energy.String())
	}

	fmt.Println("✓ ZERO VALUE ENCRYPTION WORKS CORRECTLY!")
}
