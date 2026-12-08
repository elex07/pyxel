#!/usr/bin/env python3
"""
Process Inspector for Linux (/proc analyzer)

Purpose:
    Inspects active processes on a Linux system by directly parsing the /proc
    filesystem. Detects zombie (defunct) processes and processes exceeding a
    specified Resident Set Size (RSS) memory threshold.

Usage:
    python3 proc_inspector.py [--rss-mb THRESHOLD] [--json] [--verbose]

Example:
    python3 proc_inspector.py --rss-mb 500 --json
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("proc_inspector")


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Inspect /proc for zombie and high-RSS memory processes."
    )
    parser.add_argument(
        "--rss-mb",
        type=float,
        default=512.0,
        help="RSS memory threshold in Megabytes to flag high-RSS processes (default: 512.0 MB)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format to stdout.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging.",
    )
    return parser.parse_args()


def get_page_size_kb() -> int:
    """Retrieve system page size in kilobytes to calculate memory accurately."""
    try:
        # sysconf returns bytes, convert to KB
        page_size_bytes = os.sysconf("SC_PAGE_SIZE")
        return page_size_bytes // 1024
    except (ValueError, OSError, AttributeError):
        # Fallback to standard 4KB pages if sysconf fails
        return 4


def read_proc_status(pid_path: Path) -> dict:
    """Read and parse the /proc/[pid]/status file."""
    status_data = {}
    status_file = pid_path / "status"
    try:
        with open(status_file, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split(":", 1)
                if len(parts) == 2:
                    key = parts[0].strip()
                    val = parts[1].strip()
                    status_data[key] = val
    except (PermissionError, FileNotFoundError):
        # Processes can terminate while scanning; ignore gracefully
        pass
    except Exception as e:
        logger.debug(f"Error reading {status_file}: {e}")
    return status_data


def inspect_processes(rss_threshold_kb: float) -> tuple[list[dict], list[dict]]:
    """Scan /proc for zombie processes and processes exceeding the RSS threshold."""
    zombies = []
    high_rss = []
    page_size_kb = get_page_size_kb()
    proc_dir = Path("/proc")

    if not proc_dir.exists():
        logger.error("/proc filesystem not found. Is this a Linux system?")
        sys.exit(2)

    try:
        entries = list(proc_dir.iterdir())
    except PermissionError as e:
        logger.error(f"Permission denied reading /proc: {e}")
        sys.exit(2)

    for entry in entries:
        # Process directories are purely numeric (PIDs)
        if not entry.is_dir() or not entry.name.isdigit():
            continue

        pid_str = entry.name
        try:
            pid = int(pid_str)
        except ValueError:
            continue

        status = read_proc_status(entry)
        if not status:
            continue

        name = status.get("Name", "unknown")
        state = status.get("State", "")

        # Check for Zombie state ('Z')
        # State line format example: "Z (zombie)"
        if state.startswith("Z"):
            zombies.append({
                "pid": pid,
                "name": name,
                "state": state,
                "ppid": status.get("PPid", "unknown"),
            })

        # Check for High RSS Memory usage
        # VmRSS format example: "12345 kB"
        vm_rss_str = status.get("VmRSS", "")
        if vm_rss_str:
            try:
                # Extract numeric value assuming ' kB' suffix
                rss_kb = float(vm_rss_str.split()[0])
                if rss_kb >= rss_threshold_kb:
                    high_rss.append({
                        "pid": pid,
                        "name": name,
                        "rss_kb": rss_kb,
                        "rss_mb": round(rss_kb / 1024.0, 2),
                    })
            except (ValueError, IndexError):
                pass
        else:
            # Fallback calculation using statm if VmRSS isn't available in status
            statm_file = entry / "statm"
            try:
                with open(statm_file, "r", encoding="utf-8") as f:
                    parts = f.read().split()
                    if len(parts) >= 2:
                        # resident set size is the second value in statm (in pages)
                        rss_pages = int(parts[1])
                        rss_kb = rss_pages * page_size_kb
                        if rss_kb >= rss_threshold_kb:
                            high_rss.append({
                                "pid": pid,
                                "name": name,
                                "rss_kb": rss_kb,
                                "rss_mb": round(rss_kb / 1024.0, 2),
                            })
            except (PermissionError, FileNotFoundError, ValueError):
                pass

    return zombies, high_rss


def main() -> None:
    """Main execution entrypoint."""
    args = parse_arguments()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    rss_threshold_kb = args.rss_mb * 1024.0
    logger.info(f"Starting /proc inspection. RSS threshold set to {args.rss_mb} MB.")

    zombies, high_rss = inspect_processes(rss_threshold_kb)

    # Sort high RSS processes descending by memory consumption
    high_rss.sort(key=lambda x: x["rss_kb"], reverse=True)

    result = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "zombie_count": len(zombies),
        "high_rss_count": len(high_rss),
        "zombies": zombies,
        "high_rss_processes": high_rss,
    }

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("=== /proc Process Inspection Report ===")
        print(f"Timestamp: {result['timestamp']}")
        print(f"\n[+] Zombie Processes Detected: {len(zombies)}")
        if zombies:
            print(f"{'PID':<8} {'PPID':<8} {'NAME':<20} {'STATE'}")
            print("-" * 50)
            for z in zombies:
                print(f"{z['pid']:<8} {z['ppid']:<8} {z['name']:<20} {z['state']}")
        else:
            print("  None found.")

        print(f"\n[+] High-RSS Processes (>= {args.rss_mb} MB): {len(high_rss)}")
        if high_rss:
            print(f"{'PID':<8} {'RSS (MB)':<12} {'NAME'}")
            print("-" * 40)
            for h in high_rss:
                print(f"{h['pid']:<8} {h['rss_mb']:<12} {h['name']}")
        else:
            print("  None found.")
        print("=======================================")

    # Exit with a non-zero code if anomalies/threshold breaches are found,
    # facilitating quick integration into monitoring and alerting pipelines.
    if len(zombies) > 0 or len(high_rss) > 0:
        sys.exit(1)
    
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logger.warning("Process inspection interrupted by user.")
        sys.exit(130)
    except Exception as e:
        logger.exception(f"An unexpected critical error occurred: {e}")
        sys.exit(3)
