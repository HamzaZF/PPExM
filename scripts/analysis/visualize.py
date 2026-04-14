#!/usr/bin/env python3
"""
Visualize benchmark data with clean, publication-ready plots.

Usage:
    python3 scripts/analysis/visualize.py [--input FILE] [--output DIR]

Examples:
    python3 scripts/analysis/visualize.py
    python3 scripts/analysis/visualize.py --input benchmarks/aggregated_data.json
"""

import json
import argparse
import matplotlib.pyplot as plt
import numpy as np
from pathlib import Path

# Import utility functions
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
from utils import format_time, format_bytes


def load_data(filepath: str) -> list:
    """Load aggregated benchmark data."""
    with open(filepath, 'r') as f:
        return json.load(f)


def plot_constraint_growth(data: list, output_dir: Path):
    """
    Plot constraint growth across participant counts.

    Shows how circuit constraints scale with N.
    """
    participants = [d['n'] for d in data]

    # Extract constraint counts for each circuit type
    circuit_data = {}
    for circuit_type in ['transaction', 'registration', 'exchange', 'batched_tx', 'withdrawal']:
        constraints = []
        for d in data:
            if circuit_type in d['circuits']:
                constraints.append(d['circuits'][circuit_type]['constraints'])
            else:
                constraints.append(0)
        if any(c > 0 for c in constraints):
            circuit_data[circuit_type] = constraints

    # Create plot
    fig, ax = plt.subplots(figsize=(12, 7))

    colors = {
        'transaction': '#2E86AB',
        'registration': '#A23B72',
        'exchange': '#F18F01',
        'batched_tx': '#C73E1D',
        'withdrawal': '#6A994E'
    }

    for circuit_type, constraints in circuit_data.items():
        ax.plot(participants, constraints, marker='o', linewidth=2,
                label=circuit_type.replace('_', ' ').title(),
                color=colors.get(circuit_type, '#333'))

    ax.set_xlabel('Number of Participants (N)', fontsize=12, fontweight='bold')
    ax.set_ylabel('Circuit Constraints', fontsize=12, fontweight='bold')
    ax.set_title('Circuit Constraint Growth vs Participants', fontsize=14, fontweight='bold')
    ax.set_yscale('log')
    ax.grid(True, alpha=0.3, which='both')
    ax.legend(loc='best', framealpha=0.9)

    plt.tight_layout()
    output_file = output_dir / 'constraint_growth.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  ✓ Saved: {output_file}")
    plt.close()


def plot_proving_time(data: list, output_dir: Path):
    """
    Plot proving time breakdown across participants.

    Shows stacked bar chart of time spent in each circuit.
    """
    participants = [d['n'] for d in data]

    # Extract proving times
    circuit_times = {}
    for circuit_type in ['transaction', 'registration', 'exchange', 'batched_tx', 'withdrawal']:
        times = []
        for d in data:
            if circuit_type in d['circuits']:
                time = d['circuits'][circuit_type]['proving_time']
                times.append(time)
            else:
                times.append(0)
        if any(t > 0 for t in times):
            circuit_times[circuit_type] = times

    # Create stacked bar chart
    fig, ax = plt.subplots(figsize=(14, 8))

    colors = {
        'transaction': '#2E86AB',
        'registration': '#A23B72',
        'exchange': '#F18F01',
        'batched_tx': '#C73E1D',
        'withdrawal': '#6A994E'
    }

    bottom = np.zeros(len(participants))
    for circuit_type, times in circuit_times.items():
        ax.bar(participants, times, bottom=bottom,
               label=circuit_type.replace('_', ' ').title(),
               color=colors.get(circuit_type, '#333'), alpha=0.85)
        bottom += np.array(times)

    ax.set_xlabel('Number of Participants (N)', fontsize=12, fontweight='bold')
    ax.set_ylabel('Proving Time (seconds)', fontsize=12, fontweight='bold')
    ax.set_title('Proving Time Breakdown by Circuit Type', fontsize=14, fontweight='bold')
    ax.legend(loc='upper left', framealpha=0.9)
    ax.grid(True, alpha=0.3, axis='y')

    plt.tight_layout()
    output_file = output_dir / 'proving_time_breakdown.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  ✓ Saved: {output_file}")
    plt.close()


def plot_total_runtime(data: list, output_dir: Path):
    """
    Plot total protocol runtime vs participants.

    Shows end-to-end execution time.
    """
    participants = [d['n'] for d in data]
    runtimes = [d['total_run_time'] for d in data]

    fig, ax = plt.subplots(figsize=(12, 7))

    ax.plot(participants, runtimes, marker='o', linewidth=2.5,
            markersize=8, color='#F18F01', label='Total Runtime')

    ax.set_xlabel('Number of Participants (N)', fontsize=12, fontweight='bold')
    ax.set_ylabel('Total Runtime (seconds)', fontsize=12, fontweight='bold')
    ax.set_title('Protocol Total Runtime vs Participants', fontsize=14, fontweight='bold')
    ax.grid(True, alpha=0.3)
    ax.legend(loc='best', framealpha=0.9)

    # Add trend line
    if len(participants) > 2:
        z = np.polyfit(participants, runtimes, 2)
        p = np.poly1d(z)
        ax.plot(participants, p(participants), "--", alpha=0.5,
                color='#333', label='Trend (quadratic)')
        ax.legend(loc='best', framealpha=0.9)

    plt.tight_layout()
    output_file = output_dir / 'total_runtime.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  ✓ Saved: {output_file}")
    plt.close()


def main():
    parser = argparse.ArgumentParser(
        description='Visualize benchmark data with publication-ready plots'
    )
    parser.add_argument(
        '--input',
        default='benchmarks/aggregated_data.json',
        help='Input aggregated data file (default: benchmarks/aggregated_data.json)'
    )
    parser.add_argument(
        '--output',
        default='benchmarks',
        help='Output directory for plots (default: benchmarks)'
    )

    args = parser.parse_args()

    # Resolve paths relative to project root
    script_dir = Path(__file__).parent
    project_root = script_dir.parent.parent
    input_file = project_root / args.input
    output_dir = project_root / args.output

    if not input_file.exists():
        print(f"❌ Input file not found: {input_file}")
        print(f"\nRun aggregation first:")
        print(f"  python3 scripts/analysis/aggregate.py")
        return 1

    output_dir.mkdir(parents=True, exist_ok=True)

    print("╔══════════════════════════════════════════════════════════════╗")
    print("║            Benchmark Data Visualization                      ║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print()
    print(f"Input:  {input_file}")
    print(f"Output: {output_dir}")
    print()

    print("Loading aggregated data...")
    data = load_data(str(input_file))

    if not data:
        print("❌ No data to visualize")
        return 1

    print(f"✓ Loaded {len(data)} data points")
    print()

    print("Generating plots...")
    plot_constraint_growth(data, output_dir)
    plot_proving_time(data, output_dir)
    plot_total_runtime(data, output_dir)

    print()
    print("✓ All plots generated successfully!")
    print()

    return 0


if __name__ == '__main__':
    exit(main())
