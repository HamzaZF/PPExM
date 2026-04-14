#!/bin/bash
# Benchmark Sweep Runner
# Runs protocol benchmarks with configurable participant counts
#
# Usage: ./run_benchmark_sweep.sh [START] [END] [STEP]
#   START: Minimum number of participants (default: 10)
#   END:   Maximum number of participants (default: 300)
#   STEP:  Increment between runs (default: 10)
#
# Examples:
#   ./run_benchmark_sweep.sh              # Runs N=10,20,...,300
#   ./run_benchmark_sweep.sh 10 100 10    # Runs N=10,20,...,100
#   ./run_benchmark_sweep.sh 5 50 5       # Runs N=5,10,15,...,50
#
# This script:
# 1. Generates all scenario files using the Python script
# 2. Runs the protocol for each N value
# 3. Tracks progress and allows resuming if interrupted

set -e  # Exit on error (but we'll handle errors per-iteration)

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
SCENARIOS_DIR="$ROOT_DIR/scenarios"
BENCHMARKS_DIR="$ROOT_DIR/benchmarks/protocol"
LOG_DIR="$ROOT_DIR/benchmark_logs"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Change to root directory
cd "$ROOT_DIR"

# Create directories
mkdir -p "$SCENARIOS_DIR"
mkdir -p "$BENCHMARKS_DIR"
mkdir -p "$LOG_DIR"

# Calculate total runs
TOTAL_RUNS=$(( (END_N - START_N) / STEP_N + 1 ))
echo "═══════════════════════════════════════════════════════════════════════"
echo "  PROTOCOL BENCHMARK SWEEP: N=$START_N to N=$END_N (step $STEP_N)"
echo "═══════════════════════════════════════════════════════════════════════"
echo "Total scenarios to run: $TOTAL_RUNS"
echo "Estimated time: 15-30 hours (depends on hardware)"
echo ""

# Phase 1: Generate all scenarios
echo "─────────────────────────────────────────────────────────────────────"
echo "PHASE 1: Generating scenarios..."
echo "─────────────────────────────────────────────────────────────────────"
echo ""

SCENARIO_COUNT=0
for N in $(seq $START_N $STEP_N $END_N); do
    SCENARIO_FILE="$SCENARIOS_DIR/benchmark_N${N}.json"

    # Skip if scenario already exists
    if [ -f "$SCENARIO_FILE" ]; then
        echo -e "${YELLOW}[SKIP]${NC} Scenario N=$N already exists"
    else
        echo -e "${GREEN}[GEN]${NC} Generating scenario for N=$N..."
        python3 "$ROOT_DIR/scripts/generate_auction_scenario.py" $N -o "$SCENARIO_FILE" --quiet
        SCENARIO_COUNT=$((SCENARIO_COUNT + 1))
    fi
done

echo ""
echo -e "${GREEN}✓ Generated $SCENARIO_COUNT new scenarios${NC}"
echo ""

# Phase 2: Run benchmarks
echo "─────────────────────────────────────────────────────────────────────"
echo "PHASE 2: Running benchmarks..."
echo "─────────────────────────────────────────────────────────────────────"
echo ""

RUN_COUNT=0
SUCCESS_COUNT=0
FAIL_COUNT=0
START_TIME=$(date +%s)

for N in $(seq $START_N $STEP_N $END_N); do
    RUN_COUNT=$((RUN_COUNT + 1))
    SCENARIO_FILE="$SCENARIOS_DIR/benchmark_N${N}.json"
    LOG_FILE="$LOG_DIR/benchmark_N${N}.log"

    echo "───────────────────────────────────────────────────────────────────"
    echo -e "${YELLOW}[$RUN_COUNT/$TOTAL_RUNS]${NC} Running benchmark for N=$N..."
    echo "  Scenario: $SCENARIO_FILE"
    echo "  Log:      $LOG_FILE"
    echo "  Mode:     NO-CACHE (saves disk space)"
    echo ""

    # Run the protocol with --no-cache flag and capture output
    ITER_START=$(date +%s)
    if go run cmd/protocol/main.go --no-cache "$SCENARIO_FILE" > "$LOG_FILE" 2>&1; then
        ITER_END=$(date +%s)
        ITER_DURATION=$((ITER_END - ITER_START))

        echo -e "${GREEN}✓ N=$N completed in ${ITER_DURATION}s${NC}"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))

        # Extract benchmark file name from log
        BENCHMARK_FILE=$(grep "Benchmark report saved to:" "$LOG_FILE" | awk '{print $NF}')
        if [ -n "$BENCHMARK_FILE" ]; then
            echo "  Benchmark: $BENCHMARK_FILE"
        fi
    else
        ITER_END=$(date +%s)
        ITER_DURATION=$((ITER_END - ITER_START))

        echo -e "${RED}✗ N=$N FAILED after ${ITER_DURATION}s${NC}"
        echo "  Check log: $LOG_FILE"
        FAIL_COUNT=$((FAIL_COUNT + 1))

        # Continue to next iteration instead of exiting
    fi

    # Show progress
    ELAPSED=$((ITER_END - START_TIME))
    AVG_TIME=$((ELAPSED / RUN_COUNT))
    REMAINING=$((TOTAL_RUNS - RUN_COUNT))
    ETA=$((REMAINING * AVG_TIME))

    echo ""
    echo "  Progress: $SUCCESS_COUNT succeeded, $FAIL_COUNT failed"
    echo "  Elapsed:  ${ELAPSED}s (~$((ELAPSED / 60)) min)"
    echo "  ETA:      ~${ETA}s (~$((ETA / 60)) min remaining)"
    echo ""
done

# Final summary
END_TIME=$(date +%s)
TOTAL_DURATION=$((END_TIME - START_TIME))

echo "═══════════════════════════════════════════════════════════════════════"
echo "  BENCHMARK SWEEP COMPLETE"
echo "═══════════════════════════════════════════════════════════════════════"
echo ""
echo "Total runs:     $TOTAL_RUNS"
echo -e "Succeeded:      ${GREEN}$SUCCESS_COUNT${NC}"
if [ $FAIL_COUNT -gt 0 ]; then
    echo -e "Failed:         ${RED}$FAIL_COUNT${NC}"
fi
echo "Total time:     ${TOTAL_DURATION}s (~$((TOTAL_DURATION / 60)) min)"
echo ""
echo "Results saved in: benchmarks/"
echo "Logs saved in:    $LOG_DIR/"
echo ""

if [ $SUCCESS_COUNT -eq $TOTAL_RUNS ]; then
    echo -e "${GREEN}✓ All benchmarks completed successfully!${NC}"
    echo ""
    echo "Next steps:"
    echo "  cd $ROOT_DIR"
    echo "  python3 scripts/analysis/aggregate.py --input benchmarks/protocol"
    echo "  python3 scripts/analysis/visualize.py --input benchmarks/protocol/aggregated_data.json"
else
    echo -e "${YELLOW}⚠ Some benchmarks failed. Check logs in $LOG_DIR/${NC}"
fi

echo ""
