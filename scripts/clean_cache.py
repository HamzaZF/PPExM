#!/usr/bin/env python3
"""
Clean Circuit Cache

This script removes cached circuit compilation files to free up disk space.
The cache directory stores compiled circuits (.ccs), proving keys (.pk),
and verifying keys (.vk) files that can be regenerated on next run.

Usage:
    python3 scripts/clean_cache.py              # Interactive mode (asks for confirmation)
    python3 scripts/clean_cache.py --force      # Force deletion without confirmation
    python3 scripts/clean_cache.py --dry-run    # Show what would be deleted
"""

import os
import shutil
import argparse
import sys

CACHE_DIR = ".cache"

def get_cache_size(cache_path):
    """Calculate total size of cache directory in bytes."""
    total_size = 0
    if not os.path.exists(cache_path):
        return 0

    for dirpath, dirnames, filenames in os.walk(cache_path):
        for filename in filenames:
            filepath = os.path.join(dirpath, filename)
            if os.path.exists(filepath):
                total_size += os.path.getsize(filepath)
    return total_size

def format_size(bytes_size):
    """Format bytes to human-readable size."""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_size < 1024.0:
            return f"{bytes_size:.2f} {unit}"
        bytes_size /= 1024.0
    return f"{bytes_size:.2f} TB"

def list_cache_files(cache_path):
    """List all files in cache directory."""
    if not os.path.exists(cache_path):
        return []

    files = []
    for dirpath, dirnames, filenames in os.walk(cache_path):
        for filename in filenames:
            filepath = os.path.join(dirpath, filename)
            size = os.path.getsize(filepath)
            files.append((filepath, size))
    return files

def clean_cache(cache_path, force=False, dry_run=False):
    """Remove cache directory and its contents."""
    if not os.path.exists(cache_path):
        print(f"✓ Cache directory '{cache_path}' does not exist (already clean)")
        return True

    # Get cache info
    cache_size = get_cache_size(cache_path)
    cache_files = list_cache_files(cache_path)

    if not cache_files:
        print(f"✓ Cache directory '{cache_path}' is empty")
        return True

    # Display what will be deleted
    print(f"\nCache directory: {os.path.abspath(cache_path)}")
    print(f"Total size: {format_size(cache_size)}")
    print(f"Files to delete: {len(cache_files)}")
    print()

    # List files
    print("Files:")
    for filepath, size in sorted(cache_files):
        rel_path = os.path.relpath(filepath, cache_path)
        print(f"  - {rel_path:<30} {format_size(size):>10}")
    print()

    if dry_run:
        print("✓ Dry run complete (no files deleted)")
        return True

    # Ask for confirmation unless force mode
    if not force:
        response = input("Delete these files? [y/N]: ").strip().lower()
        if response not in ['y', 'yes']:
            print("✗ Cancelled")
            return False

    # Delete cache directory
    try:
        shutil.rmtree(cache_path)
        print(f"✓ Cache cleaned successfully!")
        print(f"  Freed {format_size(cache_size)} of disk space")
        return True
    except Exception as e:
        print(f"✗ Error cleaning cache: {e}")
        return False

def main():
    parser = argparse.ArgumentParser(
        description='Clean circuit compilation cache to free up disk space'
    )
    parser.add_argument(
        '--force', '-f',
        action='store_true',
        help='Delete without confirmation'
    )
    parser.add_argument(
        '--dry-run', '-n',
        action='store_true',
        help='Show what would be deleted without actually deleting'
    )
    parser.add_argument(
        '--cache-dir',
        type=str,
        default=CACHE_DIR,
        help=f'Cache directory path (default: {CACHE_DIR})'
    )

    args = parser.parse_args()

    print("=" * 60)
    print("  CIRCUIT CACHE CLEANER")
    print("=" * 60)

    success = clean_cache(args.cache_dir, force=args.force, dry_run=args.dry_run)
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
