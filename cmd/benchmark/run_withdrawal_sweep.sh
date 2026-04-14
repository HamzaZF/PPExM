#!/bin/bash
# Withdrawal Benchmark Sweep Runner
# Runs withdrawal benchmarks with configurable participant counts
#
# Usage: ./run_benchmark_withdrawal_sweep.sh [START] [END] [STEP]
#   START: Minimum number of participants (default: 10)
#   END:   Maximum number of participants (default: 300)
#   STEP:  Increment between runs (default: 10)
#
# Examples:
#   ./run_benchmark_withdrawal_sweep.sh              # Runs N=10,20,...,300
#   ./run_benchmark_withdrawal_sweep.sh 10 100 10    # Runs N=10,20,...,100
#   ./run_benchmark_withdrawal_sweep.sh 5 50 5       # Runs N=5,10,15,...,50
#
# This script runs the isolated withdrawal circuit benchmark
# for multiple participant counts to measure linear scaling.

set -e  # Exit on error

# Parse command line arguments with defaults
START_N=${1:-10}
END_N=${2:-300}
STEP_N=${3:-10}

# Validate inputs
if ! [[ "$START_N" =~ ^[0-9]+$ ]] || ! [[ "$END_N" =~ ^[0-9]+$ ]] || ! [[ "$STEP_N" =~ ^[0-9]+$ ]]; then
    echo "Error: All arguments must be positive integers"
    echo "Usage: $0 [START] [END] [STEP]"
    exit 1
fi

if [ "$START_N" -lt 2 ]; then
    echo "Error: START must be at least 2 participants"
    exit 1
fi

if [ "$END_N" -lt "$START_N" ]; then
    echo "Error: END must be >= START"
    exit 1
fi

if [ "$STEP_N" -lt 1 ]; then
    echo "Error: STEP must be at least 1"
    exit 1
fi

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"  # Go up two levels from cmd/benchmark to project root
OUTPUT_DIR="$ROOT_DIR/benchmarks/withdrawal"
LOG_DIR="$ROOT_DIR/benchmark_logs/withdrawal"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Change to root directory
cd "$ROOT_DIR"

# Create directories
mkdir -p "$OUTPUT_DIR"
mkdir -p "$LOG_DIR"

# Show usage if help requested
if [ "$1" == "-h" ] || [ "$1" == "--help" ]; then
    echo "Usage: $0 [START_N] [END_N] [STEP_N]"
    echo ""
    echo "Examples:"
    echo "  $0              # Run N=10 to N=300, step 10 (default)"
    echo "  $0 10 100 10    # Run N=10 to N=100, step 10"
    echo "  $0 50 200 25    # Run N=50 to N=200, step 25"
    echo ""
    exit 0
fi

# Calculate total runs
TOTAL_RUNS=$(( (END_N - START_N) / STEP_N + 1 ))

echo "═══════════════════════════════════════════════════════════════════════"
echo "  WITHDRAWAL CIRCUIT BENCHMARK SWEEP"
echo "═══════════════════════════════════════════════════════════════════════"
echo "Range: N=$START_N to N=$END_N (step $STEP_N)"
echo "Total runs: $TOTAL_RUNS"
echo "Output: $OUTPUT_DIR"
echo ""

# Estimate time
AVG_PROVING_MS=417
SETUP_MS=4500
TOTAL_ESTIMATED_MS=0
for (( n=$START_N; n<=$END_N; n+=$STEP_N )); do
    TOTAL_ESTIMATED_MS=$(( TOTAL_ESTIMATED_MS + SETUP_MS + (n * AVG_PROVING_MS) ))
done
ESTIMATED_MINUTES=$(( TOTAL_ESTIMATED_MS / 60000 ))
echo -e "${BLUE}Estimated total time: ~$ESTIMATED_MINUTES minutes${NC}"
echo ""

# Start sweep
echo "─────────────────────────────────────────────────────────────────────"
echo "Starting benchmark sweep..."
echo "─────────────────────────────────────────────────────────────────────"
echo ""

RUN_COUNT=0
FAILED_COUNT=0
START_TIME=$(date +%s)

for (( n=$START_N; n<=$END_N; n+=$STEP_N )); do
    RUN_COUNT=$((RUN_COUNT + 1))

    echo -e "${YELLOW}[$RUN_COUNT/$TOTAL_RUNS]${NC} Running N=$n..."

    LOG_FILE="$LOG_DIR/N${n}.log"

    # Run benchmark
    ITERATION_START=$(date +%s)

    if go run cmd/benchmark/withdrawal/main.go $n > "$LOG_FILE" 2>&1; then
        ITERATION_END=$(date +%s)
        DURATION=$((ITERATION_END - ITERATION_START))

        echo -e "${GREEN}✓${NC} N=$n completed in ${DURATION}s"

        # Show progress
        ELAPSED=$((ITERATION_END - START_TIME))
        AVG_TIME_PER_RUN=$((ELAPSED / RUN_COUNT))
        REMAINING_RUNS=$((TOTAL_RUNS - RUN_COUNT))
        ETA_SECONDS=$((REMAINING_RUNS * AVG_TIME_PER_RUN))
        ETA_MINUTES=$((ETA_SECONDS / 60))

        echo -e "   Progress: $RUN_COUNT/$TOTAL_RUNS | Elapsed: ${ELAPSED}s | ETA: ~${ETA_MINUTES}m"
    else
        ITERATION_END=$(date +%s)
        echo -e "${RED}✗${NC} N=$n failed (see $LOG_FILE)"
        FAILED_COUNT=$((FAILED_COUNT + 1))
    fi

    echo ""
done

# Final summary
END_TIME=$(date +%s)
TOTAL_DURATION=$((END_TIME - START_TIME))
TOTAL_MINUTES=$((TOTAL_DURATION / 60))

echo "═══════════════════════════════════════════════════════════════════════"
echo "  BENCHMARK SWEEP COMPLETE"
echo "═══════════════════════════════════════════════════════════════════════"
echo "Total runs:     $RUN_COUNT"
echo "Successful:     $((RUN_COUNT - FAILED_COUNT))"
echo "Failed:         $FAILED_COUNT"
echo "Total time:     ${TOTAL_MINUTES}m (${TOTAL_DURATION}s)"
echo ""
echo "Results saved to: $OUTPUT_DIR"
echo "Logs saved to:    $LOG_DIR"
echo ""

if [ $FAILED_COUNT -eq 0 ]; then
    echo -e "${GREEN}✓ All benchmarks completed successfully!${NC}"
else
    echo -e "${YELLOW}⚠ Some benchmarks failed. Check logs in $LOG_DIR${NC}"
fi

# List generated files
echo ""
echo "Generated files:"
ls -lh "$OUTPUT_DIR"/*.json | tail -5

echo ""
echo "To visualize results, run:"
echo "  cd $ROOT_DIR"
echo "  python3 scripts/analysis/aggregate.py --input benchmarks/withdrawal"
echo "  python3 scripts/analysis/visualize.py --input benchmarks/withdrawal/aggregated_data.json"
