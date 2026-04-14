# PPEM - Privacy-Preserving Exchange Mechanism

## What It Does

**PPEM** Enables participants to trade digital assets (e.g., coins or energy credits) through a double-auction mechanism while preserving the privacy of bids, identities, and balances. This is achieved through a hybrid zero-knowledge architecture combining **zk-SNARKs** and the **RISC Zero zkVM**.


## Prerequisites

- Go 1.23+
- Rust + Cargo
- Python 3.x (with matplotlib, numpy)
- Node.js + npm (for snarkjs)
- RISC Zero toolkit

## Installation & Setup

### 1. Install Dependencies

```bash
# Install Go 1.23+
# Follow instructions at https://go.dev/doc/install

# Install Rust and Cargo
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Install Python dependencies
pip3 install matplotlib numpy

# Install Node.js + snarkjs
# Install Node.js from https://nodejs.org
npm install -g snarkjs

# Install RISC Zero toolkit
# Follow instructions at https://dev.risczero.com/api/zkvm/install
```

### 2. Build RISC Zero Component

```bash
cd risc0
cargo build --release
cd ..
```

### 3. Download RISC Zero Verification Artifacts

```bash
# Create circom directory
mkdir -p circom

# Download stark_verify circuit
wget -O circom/stark_verify https://risc-zero-artefacts.s3.us-east-1.amazonaws.com/stark_verify

# Download stark_verify proving key
wget -O circom/stark_verify_final.zkey https://risc-zero-artefacts.s3.us-east-1.amazonaws.com/stark_verify_final.zkey

# Make executable
chmod +x circom/stark_verify
```

### 4. Install RapidSnark Prover

```bash
# Follow instructions at https://github.com/iden3/rapidsnark
# After building, copy prover binary:
cp /path/to/rapidsnark/build/prover circom/prover
chmod +x circom/prover
```

### 5. Download Go Dependencies

```bash
go mod download
```

### 6. Verify Installation

```bash
# Check Go version
go version

# Check Rust version
rustc --version

# Check RISC Zero installation
cargo risczero --version

# Check Python dependencies
python3 -c "import matplotlib, numpy; print('OK')"

# Check snarkjs
snarkjs --version

# Verify circom files
ls -lh circom/stark_verify circom/stark_verify_final.zkey
```

## Commands

### Run Protocol

```bash
# Basic execution (10 participants)
go run cmd/protocol/main.go scenarios/auction_N10.json

# Larger scenario (100 participants)
go run cmd/protocol/main.go scenarios/auction_N100.json

# Enable withdrawal mode (simulates dishonest auctioneer)
go run cmd/protocol/main.go --withdrawal scenarios/auction_N20.json

# Disable circuit caching (saves disk space)
go run cmd/protocol/main.go --no-cache scenarios/auction_N30.json
```

### Generate Scenarios

Create auction scenarios with desired number of participants:

```bash
# Generate scenario for N participants
python3 scripts/generate_auction_scenario.py <N> -o scenarios/auction_N<N>.json

# Example: 10 participants
python3 scripts/generate_auction_scenario.py 10 -o scenarios/auction_N10.json

# Example: 100 participants with specific seed for reproducibility
python3 scripts/generate_auction_scenario.py 100 -o scenarios/auction_N100.json --seed 42
```

### Clean Cache

Circuit compilation creates cached files (~17MB per run). Clean them to free disk space:

```bash
# Interactive mode (asks for confirmation)
python3 scripts/clean_cache.py

# Force delete without confirmation
python3 scripts/clean_cache.py --force

# Dry run (show what would be deleted)
python3 scripts/clean_cache.py --dry-run
```

### Run Benchmarks

```bash
# Full benchmark sweep (automatically generates scenarios + runs protocol)
cd cmd/benchmark
./run_sweep.sh [START] [END] [STEP]

# Examples:
./run_sweep.sh              # Default: N=10,20,...,300 (15-30 hours)
./run_sweep.sh 10 100 10    # N=10,20,...,100
./run_sweep.sh 5 50 5       # N=5,10,15,...,50

# Withdrawal phase benchmarks
./run_withdrawal_sweep.sh [START] [END] [STEP]

# Analyze results
cd ../..
python3 scripts/analysis/aggregate.py --input benchmarks/protocol
python3 scripts/analysis/visualize.py
```

## How It Works

The protocol executes in 5 phases:

1. **Setup** - Compile circuits, initialize participants with balances
2. **Registration** - Participants submit encrypted orders
3. **Exchange** - Auctioneer decrypts orders, runs double auction in RISC Zero zkVM, distributes results
4. **Finalization** - Results committed to ledger
5. **Withdrawal** - Emergency recovery if auctioneer is dishonest

### Key Technologies

- **Groth16 SNARKs** — Succinct non-interactive arguments of knowledge (SNARKs) that provide constant-size proofs and efficient verification. In this protocol, the Groth16 scheme is implemented using the **gnark** framework.
- **RISC Zero zkVM** — Zero-knowledge virtual machine (zkVM) based on the RISC-V architecture, enabling general-purpose verifiable computation. Within the protocol, it allows any allocation function $\mathcal{F}$ to be implemented in Rust and automatically executed under zero-knowledge.
- **MiMC** - Cryptographic primitive employed for pseudorandom function (PRF), commitment (COM), hash, and key generation (KeyGen) operations.
- **DH–OTP Encryption** — Field-native encryption scheme combining Diffie–Hellman key exchange with a one-time pad (OTP) derived through a MiMC-based key derivation function (KDF) to enable efficient and secure ciphertext generation within zk-SNARK circuits.
- **Merkle Tree** (depth 13) - Supports 8,192 notes

## Project Structure

```
ppem-implementation/
├── cmd/                          # Entry points
│   ├── protocol/main.go         # Main protocol executable
│   └── benchmark/               # Benchmark tools
│       ├── withdrawal/main.go   # Withdrawal benchmark
│       ├── run_sweep.sh         # Full benchmark sweep
│       └── run_withdrawal_sweep.sh
├── internal/                     # Shared library code
│   ├── circuits.go              # ZK circuit definitions (~1600 lines)
│   ├── crypto.go                # Cryptographic primitives (~500 lines)
│   ├── ledger.go                # State management, Merkle tree (~700 lines)
│   ├── node.go                  # Participant/Auctioneer logic (~1900 lines)
│   ├── orchestrator.go          # Protocol orchestration
│   ├── types.go                 # Data structures
│   ├── benchmark.go             # Benchmark utilities
│   └── encryption_test.go       # Tests
├── scripts/                      # Utilities
│   ├── generate_auction_scenario.py
│   ├── clean_cache.py
│   └── analysis/                # Benchmark analysis
│       ├── aggregate.py         # Aggregate data
│       └── visualize.py         # Generate plots
├── risc0/                        # RISC Zero zkVM (Rust)
│   ├── host/                    # Proof generation
│   └── methods/guest/           # Auction algorithm
├── risc0_go/                     # Go ↔ RISC Zero bindings
├── benchmarks/                   # Benchmark outputs
│   ├── protocol/
│   └── withdrawal/
├── scenarios/                    # Test scenarios
├── circom/                       # RISC Zero verification (bundled)
└── go.mod
```