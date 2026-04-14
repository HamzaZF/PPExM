#!/usr/bin/env python3
"""
Shared utility functions for benchmark analysis.
"""

import re
from typing import Union


def parse_duration(duration_str: str) -> float:
    """
    Convert duration string to seconds.

    Handles formats like:
    - "1h47m15.074275354s"
    - "3m49.579598942s"
    - "866.731229ms"
    - "5.5s"

    Args:
        duration_str: Duration string with units (h/m/s/ms)

    Returns:
        Duration in seconds as float
    """
    if not duration_str:
        return 0.0

    total_seconds = 0.0

    # Milliseconds (check first to avoid 'm' in 'ms')
    if 'ms' in duration_str:
        ms = float(re.sub(r'[^\d.]', '', duration_str))
        return ms / 1000.0

    # Hours
    if 'h' in duration_str:
        match = re.search(r'(\d+)h', duration_str)
        if match:
            total_seconds += int(match.group(1)) * 3600
            duration_str = duration_str.replace(match.group(0), '')

    # Minutes
    if 'm' in duration_str:
        match = re.search(r'(\d+)m', duration_str)
        if match:
            total_seconds += int(match.group(1)) * 60
            duration_str = duration_str.replace(match.group(0), '')

    # Seconds
    if 's' in duration_str:
        match = re.search(r'([\d.]+)s', duration_str)
        if match:
            total_seconds += float(match.group(1))

    return total_seconds


def extract_participant_count(filename: str) -> Union[int, None]:
    """
    Extract N from filename like '2025-10-27_160737_BW6761_N10.json'.

    Args:
        filename: Benchmark filename

    Returns:
        Participant count or None if not found
    """
    match = re.search(r'_N(\d+)', filename)
    return int(match.group(1)) if match else None


def format_time(seconds: float) -> str:
    """
    Format seconds to human-readable string.

    Args:
        seconds: Duration in seconds

    Returns:
        Formatted string like "1h 30m" or "45.2s"
    """
    if seconds == 0:
        return "0s"

    if seconds < 1:
        return f"{seconds * 1000:.1f}ms"
    elif seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        mins = int(seconds / 60)
        secs = seconds % 60
        return f"{mins}m {secs:.0f}s"
    else:
        hours = int(seconds / 3600)
        mins = int((seconds % 3600) / 60)
        return f"{hours}h {mins}m"


def format_bytes(size_bytes: int) -> str:
    """
    Format bytes to human-readable string.

    Args:
        size_bytes: Size in bytes

    Returns:
        Formatted string like "1.2 MB" or "388 B"
    """
    if size_bytes == 0:
        return "0 B"

    units = ['B', 'KB', 'MB', 'GB']
    unit_index = 0
    size = float(size_bytes)

    while size >= 1024 and unit_index < len(units) - 1:
        size /= 1024
        unit_index += 1

    if size < 10:
        return f"{size:.1f} {units[unit_index]}"
    else:
        return f"{size:.0f} {units[unit_index]}"
