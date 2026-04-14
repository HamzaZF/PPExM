#!/usr/bin/env python3
"""
Aggregate benchmark data from JSON files into unified dataset.

Usage:
    python3 scripts/analysis/aggregate.py [--input DIR] [--output FILE]

Examples:
    python3 scripts/analysis/aggregate.py
    python3 scripts/analysis/aggregate.py --input benchmarks/protocol
"""

import json
import glob
import os
import argparse
from collections import defaultdict
from pathlib import Path

# Import utility functions
import sys
sys.path.insert(0, os.path.dirname(__file__))
from utils import parse_duration, extract_participant_count


def aggregate_benchmarks(benchmark_dir: str) -> list:
    """
    Aggregate all benchmark JSON files from a directory.

    Args:
        benchmark_dir: Directory containing benchmark JSON files

    Returns:
        List of aggregated data dictionaries, sorted by participant count
    """
    pattern = os.path.join(benchmark_dir, '*.json')
    files = glob.glob(pattern)

    # Skip symlinks and aggregated files
    files = [f for f in files if 'latest.json' not in f and 'aggregated' not in f]

    data_by_n = defaultdict(lambda: {
        'n': 0,
        'timestamp': '',
        'total_run_time': 0.0,
        'circuits': {}
    })

    for filepath in sorted(files):
        n = extract_participant_count(os.path.basename(filepath))
        if n is None:
            continue

        with open(filepath, 'r') as f:
            benchmark = json.load(f)

        entry = data_by_n[n]
        entry['n'] = n
        entry['timestamp'] = benchmark.get('timestamp', '')
        entry['total_run_time'] = parse_duration(benchmark.get('total_run_time', ''))

        # Extract circuit data
        for circuit in benchmark.get('circuits', []):
            circuit_type = circuit['circuit_type']
            entry['circuits'][circuit_type] = {
                'constraints': circuit.get('constraints', 0),
                'compile_time': parse_duration(circuit.get('compile_time', '')),
                'proving_time': parse_duration(circuit.get('proving_time', '')),
                'verification_time': parse_duration(circuit.get('verification_time', '')),
                'proof_size_bytes': circuit.get('proof_size_bytes', 0),
                'num_proofs_generated': circuit.get('num_proofs_generated', 0),
                'num_proofs_verified': circuit.get('num_proofs_verified', 0),
                'loaded_from_cache': circuit.get('loaded_from_cache', False),
                'num_participants': circuit.get('num_participants', n)
            }

    # Convert to sorted list
    return sorted(data_by_n.values(), key=lambda x: x['n'])


def main():
    parser = argparse.ArgumentParser(
        description='Aggregate benchmark data from JSON files'
    )
    parser.add_argument(
        '--input',
        default='benchmarks',
        help='Input directory containing benchmark JSONs (default: benchmarks)'
    )
    parser.add_argument(
        '--output',
        default=None,
        help='Output file path (default: INPUT/aggregated_data.json)'
    )

    args = parser.parse_args()

    # Resolve paths relative to project root
    script_dir = Path(__file__).parent
    project_root = script_dir.parent.parent
    input_dir = project_root / args.input

    if not input_dir.exists():
        print(f"❌ Input directory not found: {input_dir}")
        return 1

    output_file = args.output
    if output_file is None:
        output_file = input_dir / 'aggregated_data.json'
    else:
        output_file = Path(output_file)

    print()
    print(f"Input:  {input_dir}")
    print(f"Output: {output_file}")
    print()

    print("Aggregating benchmark data...")
    data = aggregate_benchmarks(str(input_dir))

    if not data:
        print("⚠️ No benchmark data found")
        return 1

    # Save aggregated data
    with open(output_file, 'w') as f:
        json.dump(data, f, indent=2)

    print(f"✓ Aggregated {len(data)} benchmark runs")
    print(f"✓ Saved to: {output_file}")
    print()

    # Print summary
    print("Summary:")
    print(f"  Participant counts (N): {', '.join(str(d['n']) for d in data)}")

    circuit_types = set()
    for d in data:
        circuit_types.update(d['circuits'].keys())
    print(f"  Circuit types: {', '.join(sorted(circuit_types))}")
    print()

    return 0


if __name__ == '__main__':
    exit(main())
