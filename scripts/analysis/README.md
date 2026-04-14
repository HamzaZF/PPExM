# Benchmark Analysis Scripts

Clean, production-ready scripts for analyzing and visualizing benchmark data.

## Scripts

### `aggregate.py`
Aggregates benchmark JSON files into a single unified dataset.

**Usage:**
```bash
# Aggregate protocol benchmarks
python3 scripts/analysis/aggregate.py --input benchmarks/protocol

# Aggregate withdrawal benchmarks
python3 scripts/analysis/aggregate.py --input benchmarks/withdrawal

# Custom output location
python3 scripts/analysis/aggregate.py --input benchmarks --output custom/path.json
```

**Output:** `aggregated_data.json` in the input directory

### `visualize.py`
Generates publication-ready plots from aggregated data.

**Usage:**
```bash
# Visualize protocol benchmarks
python3 scripts/analysis/visualize.py --input benchmarks/protocol/aggregated_data.json

# Visualize withdrawal benchmarks
python3 scripts/analysis/visualize.py --input benchmarks/withdrawal/aggregated_data.json

# Custom output directory
python3 scripts/analysis/visualize.py --input data.json --output plots/
```

**Outputs:**
- `constraint_growth.png` - Log-scale constraint growth by circuit
- `proving_time_breakdown.png` - Stacked bar chart of proving times
- `total_runtime.png` - Total protocol runtime vs participants

### `utils.py`
Shared utility functions (duration parsing, formatting, etc.)

## Typical Workflow

1. **Run benchmarks:**
   ```bash
   cd cmd/benchmark
   ./run_sweep.sh 10 100 10
   ```

2. **Aggregate results:**
   ```bash
   python3 scripts/analysis/aggregate.py --input benchmarks/protocol
   ```

3. **Visualize:**
   ```bash
   python3 scripts/analysis/visualize.py --input benchmarks/protocol/aggregated_data.json
   ```

## Requirements

- Python 3.7+
- matplotlib
- numpy

Install with:
```bash
pip3 install matplotlib numpy
```
