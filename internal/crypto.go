// Package main implements cryptographic primitives for the privacy-preserving protocol.
//
// Key operations:
// - DH key exchange on BLS12-377 for circuit-compatible encryption
// - ECDH on P-256 for efficient off-circuit note encryption
// - MiMC hashing (circuit-friendly with low multiplicative complexity)
// - DH-OTP encryption for registration data and transaction notes
// - Commitment and serial number computation for double-spend prevention
package internal

import (
	"crypto/rand"
	"fmt"
	"math/big"

	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	bls12377_fr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	bw6761fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	mimcNative "github.com/consensys/gnark-crypto/ecc/bw6-761/fr/mimc"
)

// GenerateDHKeys generates a DH key pair on BLS12-377.
// BLS12-377 is used because its base field equals BW6-761's scalar field,
// allowing efficient in-circuit operations.
func GenerateDHKeys() (*bls12377_fr.Element, *bls12377.G1Affine, error) {
	var privateKey bls12377_fr.Element
	privateKey.SetRandom()

	var g1Gen, _, _, _ = bls12377.Generators()
	var g, publicKey bls12377.G1Affine
	g.FromJacobian(&g1Gen)
	publicKey.ScalarMultiplication(&g, privateKey.BigInt(new(big.Int)))

	return &privateKey, &publicKey, nil
}

// ComputeDHSharedSecret computes G^(ab) from private key a and public key G^b.
func ComputeDHSharedSecret(privateKey *bls12377_fr.Element, publicKey *bls12377.G1Affine) *bls12377.G1Affine {
	var shared bls12377.G1Affine
	shared.ScalarMultiplication(publicKey, privateKey.BigInt(new(big.Int)))
	return &shared
}

// MiMCHash computes the MiMC hash with proper field element marshaling.
// Returns FieldElement48 (48-byte marshalled BW6-761 field element).
func MiMCHash(data []byte) FieldElement48 {
	h := mimcNative.NewMiMC()
	var elem bw6761fr.Element
	elem.SetBytes(data)
	h.Write(elem.Marshal())
	hashOutput := h.Sum(nil)

	// Return as marshalled field element (48 bytes)
	return NewFieldElement48FromBytes(hashOutput)
}

// HashToFieldElement converts data to a field element via MiMC hash.
// Returns the hash as a big.Int for arithmetic operations.
func HashToFieldElement(data []byte) *big.Int {
	hash := MiMCHash(data)
	return hash.ToBigInt()
}

// ComputeNoteCommitment computes cm = MiMC(coins || energy || pk || ρ || r).
// Returns FieldElement48 (48-byte marshalled BW6-761 field element).
func ComputeNoteCommitment(coins, energy *big.Int, owner FieldElement48, rho, rand FieldElement48) FieldElement48 {
	h := mimcNative.NewMiMC()

	// Convert to field elements and marshal to match circuit behavior
	var coinsElem, energyElem bw6761fr.Element
	coinsElem.SetBigInt(coins)
	energyElem.SetBigInt(energy)

	h.Write(coinsElem.Marshal())
	h.Write(energyElem.Marshal())
	h.Write(owner[:]) // Already 48-byte marshalled field element
	h.Write(rho[:])   // Already 48-byte marshalled field element
	h.Write(rand[:])  // Already 48-byte marshalled field element

	hashOutput := h.Sum(nil)

	// Return as marshalled field element (48 bytes)
	return NewFieldElement48FromBytes(hashOutput)
}

// ComputeSerialNumber computes sn = MiMC(sk || ρ) to prevent double-spending.
// Returns FieldElement48 (48-byte marshalled BW6-761 field element).
func ComputeSerialNumber(secretKey FieldElement48, rho FieldElement48) FieldElement48 {
	h := mimcNative.NewMiMC()
	h.Write(secretKey[:]) // Already 48-byte marshalled field element
	h.Write(rho[:])       // Already 48-byte marshalled field element
	hashOutput := h.Sum(nil)

	// Return as marshalled field element (48 bytes)
	return NewFieldElement48FromBytes(hashOutput)
}

// ComputePublicKeyFromSecret derives pk = MiMC(sk).
// Returns FieldElement48 (48-byte marshalled BW6-761 field element).
func ComputePublicKeyFromSecret(secretKey FieldElement48) FieldElement48 {
	h := mimcNative.NewMiMC()
	h.Write(secretKey[:]) // Already 48-byte marshalled field element
	hashOutput := h.Sum(nil)

	// Return as marshalled field element (48 bytes)
	return NewFieldElement48FromBytes(hashOutput)
}

// ComputePublicKeyFromBigInt derives pk = MiMC(sk) from a big.Int secret key.
// Returns FieldElement48 (48-byte marshalled BW6-761 field element).
func ComputePublicKeyFromBigInt(secretKey *big.Int) FieldElement48 {
	h := mimcNative.NewMiMC()
	var elem bw6761fr.Element
	elem.SetBigInt(secretKey)
	h.Write(elem.Marshal())
	hashOutput := h.Sum(nil)

	// Return as marshalled field element (48 bytes)
	return NewFieldElement48FromBytes(hashOutput)
}

// buildMiMCMaskChain generates [H(point), H(H(point)), ...] for DH-OTP encryption.
// Reset() is called between iterations to ensure each mask depends only on the previous one.
func buildMiMCMaskChain(sharedSecret *bls12377.G1Affine, length int) []*big.Int {
	masks := make([]*big.Int, length)
	h := mimcNative.NewMiMC()

	// Convert point coordinates to field elements and hash
	var xElem, yElem bw6761fr.Element
	xElem.SetBigInt(sharedSecret.X.BigInt(new(big.Int)))
	yElem.SetBigInt(sharedSecret.Y.BigInt(new(big.Int)))

	h.Write(xElem.Marshal())
	h.Write(yElem.Marshal())
	currentHash := h.Sum(nil)
	masks[0] = new(big.Int).SetBytes(currentHash)

	// Chain subsequent hashes with Reset between iterations
	for i := 1; i < length; i++ {
		h.Reset()
		var hashElem bw6761fr.Element
		hashElem.SetBytes(currentHash)
		h.Write(hashElem.Marshal())
		currentHash = h.Sum(nil)
		masks[i] = new(big.Int).SetBytes(currentHash)
	}

	return masks
}

// EncryptRegistrationData encrypts [pkOut, skIn, price, coins, energy, role, quantity]
// using DH-OTP: ciphertext[i] = plaintext[i] + mask[i] (mod field order).
// pkOut is FieldElement48, converted to big.Int for encryption.
func EncryptRegistrationData(
	sharedSecret *bls12377.G1Affine,
	pkOut FieldElement48,
	skIn *big.Int,
	price, coins, energy *big.Int,
	role, quantity int64,
) [7]*big.Int {
	masks := buildMiMCMaskChain(sharedSecret, 7)

	var ciphertext [7]*big.Int
	ciphertext[0] = new(big.Int).Add(pkOut.ToBigInt(), masks[0])
	ciphertext[1] = new(big.Int).Add(skIn, masks[1])
	ciphertext[2] = new(big.Int).Add(price, masks[2])
	ciphertext[3] = new(big.Int).Add(coins, masks[3])
	ciphertext[4] = new(big.Int).Add(energy, masks[4])
	ciphertext[5] = new(big.Int).Add(big.NewInt(role), masks[5])
	ciphertext[6] = new(big.Int).Add(big.NewInt(quantity), masks[6])

	return ciphertext
}

// DecryptRegistrationData decrypts registration fields: plaintext[i] = ciphertext[i] - mask[i].
func DecryptRegistrationData(
	ciphertext [7]*big.Int,
	sharedSecret *bls12377.G1Affine,
) [7]*big.Int {
	masks := buildMiMCMaskChain(sharedSecret, 7)

	var plaintext [7]*big.Int
	for i := 0; i < 7; i++ {
		plaintext[i] = new(big.Int).Sub(ciphertext[i], masks[i])
	}

	return plaintext
}

// BuildCircuitEncryption encrypts note fields for inclusion as public circuit inputs.
func BuildCircuitEncryption(
	encryptionKey bls12377.G1Affine,
	owner FieldElement48,
	coins, energy *big.Int,
	rho, rand FieldElement48,
	commitment FieldElement48,
) [6]*big.Int {
	masks := buildMiMCMaskChain(&encryptionKey, 6)

	// Convert field elements to BigInt for arithmetic
	ownerInt := owner.ToBigInt()
	commitmentInt := commitment.ToBigInt()

	// Perform encryption: ciphertext = plaintext + mask (mod r)
	fieldModulus := bw6761fr.Modulus()

	var encrypted [6]*big.Int
	encrypted[0] = new(big.Int).Add(ownerInt, masks[0])
	encrypted[0].Mod(encrypted[0], fieldModulus)

	encrypted[1] = new(big.Int).Add(coins, masks[1])
	encrypted[1].Mod(encrypted[1], fieldModulus)

	encrypted[2] = new(big.Int).Add(energy, masks[2])
	encrypted[2].Mod(encrypted[2], fieldModulus)

	encrypted[3] = new(big.Int).Add(rho.ToBigInt(), masks[3])
	encrypted[3].Mod(encrypted[3], fieldModulus)

	encrypted[4] = new(big.Int).Add(rand.ToBigInt(), masks[4])
	encrypted[4].Mod(encrypted[4], fieldModulus)

	encrypted[5] = new(big.Int).Add(commitmentInt, masks[5])
	encrypted[5].Mod(encrypted[5], fieldModulus)

	return encrypted
}

// DecryptCircuitCiphertext decrypts public circuit encryption values.
func DecryptCircuitCiphertext(
	ciphertext [6]*big.Int,
	auctioneerPrivateKey *bls12377_fr.Element,
	participantPublicKey *bls12377.G1Affine,
) (*Note, error) {
	sharedSecret := ComputeDHSharedSecret(auctioneerPrivateKey, participantPublicKey)
	return DecryptCircuitCiphertextFromSender(ciphertext, sharedSecret)
}

// DecryptCircuitCiphertextFromSender decrypts CNew using the DH shared secret.
func DecryptCircuitCiphertextFromSender(
	ciphertext [6]*big.Int,
	sharedSecret *bls12377.G1Affine,
) (*Note, error) {
	masks := buildMiMCMaskChain(sharedSecret, 6)

	// Decrypt: plaintext = ciphertext - mask (mod r)
	fieldModulus := bw6761fr.Modulus()

	var decrypted [6]*big.Int
	for i := 0; i < 6; i++ {
		decrypted[i] = new(big.Int).Sub(ciphertext[i], masks[i])
		decrypted[i].Mod(decrypted[i], fieldModulus)
	}

	// Convert decrypted big.Ints to FieldElement48
	owner := NewFieldElement48FromBigInt(decrypted[0])
	rho := NewFieldElement48FromBigInt(decrypted[3])
	rand := NewFieldElement48FromBigInt(decrypted[4])
	cm := NewFieldElement48FromBigInt(decrypted[5])

	return &Note{
		Coins:  decrypted[1],
		Energy: decrypted[2],
		Owner:  owner, // FieldElement48 (48 bytes)
		Rho:    rho,   // FieldElement48 (48 bytes)
		Rand:   rand,  // FieldElement48 (48 bytes)
		Cm:     cm,    // FieldElement48 (48 bytes)
	}, nil
}

// GenerateRandomBytes generates cryptographically secure random bytes using crypto/rand.
func GenerateRandomBytes(length int) ([]byte, error) {
	bytes := make([]byte, length)
	_, err := rand.Read(bytes)
	if err != nil {
		return nil, fmt.Errorf("random generation failed: %w", err)
	}
	return bytes, nil
}

// GenerateRandomFieldElement generates a random field element.
func GenerateRandomFieldElement() (*big.Int, error) {
	bytes, err := GenerateRandomBytes(32)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(bytes), nil
}
