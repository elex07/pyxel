#!/usr/bin/env python3
"""
Kernel dmesg and Syslog OOM Killer Parser

This tool parses kernel logs (from 'dmesg' or standard log files like
/var/log/syslog and /var/log/kern.log) to identify and summarize
Out-Of-Memory (OOM) killer events and the processes (victims) that were
terminated.

Usage:
    python oom_parser.py [--source {dmesg,file}] [--path PATH] [--json]

Examples:
    python oom_parser.py --source dmesg
    python oom_parser.py --source file --path /var/log/syslog --json
"""

import argparse
import json
import logging
import re
import sys
from datetime import datetime
from pathlib import Path
import subprocess

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("oom_parser")

# Regex patterns for OOM detection
# Matches common kernel OOM trigger signatures and victim selection logs
OOM_TRIGGER_PATTERN = re.compile(
    r"(?:invoked oom-killer|Out of memory: Kill process|oom_reaper: process memory reclaimed)",
    re.IGNORECASE,
)
PROCESS_KILL_PATTERN = re.compile(
    r"(?:Out of memory: Kill process|Killed process|oom-killer:.*constraint) \d+ \((.*?)\)",
    re.IGNORECASE,
)
PROCESS_DETAILS_PATTERN = re.compile(
    r"(?:Killed process|Kill process)\s+(\d+)\s+\((.*?)\).*total-anon-kB=(\d+).*anon-rss-kB=(\d+)",
    re.IGNORECASE,
)
GENERIC_KILL_PATTERN = re.compile(
    r"(?:Killed process|Kill process)\s+(\d+)\s+\((.*?)\)",
    re.IGNORECASE,
)


def fetch_dmesg_logs() -> list:
    """Fetches kernel logs using the dmesg command."""
    try:
        logger.info("Fetching logs via 'dmesg' command...")
        result = subprocess.run(
            ["dmesg"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
            timeout=10,
        )
        return result.stdout.splitlines()
    except subprocess.CalledProcessError as e:
        logger.error("Failed to execute dmesg: %s", e.stderr.strip())
        sys.exit(2)
    except subprocess.TimeoutExpired:
        logger.error("Timed out while executing dmesg.")
        sys.exit(3)
    except FileNotFoundError:
        logger.error("The 'dmesg' binary was not found on this system.")
        sys.exit(4)


def fetch_file_logs(file_path: Path) -> list:
    """Reads logs from a specified file path (e.g., /var/log/syslog)."""
    if not file_path.exists():
        logger.error("Log file path does not exist: %s", file_path)
        sys.exit(5)
    
    if not file_path.is_file():
        logger.error("Path is not a valid file: %s", file_path)
        sys.exit(6)

    try:
        logger.info("Reading logs from file: %s", file_path)
        # Using errors='ignore' to gracefully handle potential decoding issues in raw logs
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.readlines()
    except PermissionError:
        logger.error("Permission denied when reading log file: %s", file_path)
        sys.exit(7)
    except Exception as e:
        logger.error("Unexpected error reading log file %s: %s", file_path, e)
        sys.exit(8)


def parse_oom_events(log_lines: list) -> list:
    """
    Parses a list of log lines to extract OOM events and victim processes.
    Returns a list of structured dictionaries detailing each event.
    """
    events = []
    current_event = None

    for line in log_lines:
        line_str = line.strip()

        # Detect start of an OOM event block
        if OOM_TRIGGER_PATTERN.search(line_str):
            if current_event:
                events.append(current_event)
            current_event = {
                "timestamp": datetime.utcnow().isoformat(),
                "raw_trigger_line": line_str,
                "victims": [],
            }

        # Check for process terminations within the log stream
        kill_match = GENERIC_KILL_PATTERN.search(line_str)
        if kill_match:
            pid = kill_match.group(1)
            process_name = kill_match.group(2)
            
            victim_info = {
                "pid": pid,
                "process_name": process_name,
                "details_line": line_str,
            }

            # Try to extract extended metrics if available in the same line
            details_match = PROCESS_DETAILS_PATTERN.search(line_str)
            if details_match:
                victim_info["total_anon_kb"] = int(details_match.group(3))
                victim_info["anon_rss_kb"] = int(details_match.group(4))

            if current_event is None:
                # Standalone kill message without preceding trigger line
                current_event = {
                    "timestamp": datetime.utcnow().isoformat(),
                    "raw_trigger_line": "Standalone OOM termination detected",
                    "victims": [],
                }
            
            # Avoid duplicate entries of the same victim in the same event block
            if victim_info not in current_event["victims"]:
                current_event["victims"].append(victim_info)

    # Append the last processed event if active
    if current_event:
        events.append(current_event)

    return events


def summarize_events(events: list) -> dict:
    """Generates an aggregate summary of parsed OOM events."""
    total_events = len(events)
    total_victims = sum(len(e["victims"]) for e in events)
    victim_process_counts = {}

    for event in events:
        for victim in event["victims"]:
            name = victim["process_name"]
            victim_process_counts[name] = victim_process_counts.get(name, 0) + 1

    return {
        "total_oom_events": total_events,
        "total_victims_killed": total_victims,
        "victim_breakdown": victim_process_counts,
        "events": events,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Summarize Linux kernel OOM killer events and victim processes."
    )
    parser.add_argument(
        "--source",
        choices=["dmesg", "file"],
        default="dmesg",
        help="Source of kernel logs: 'dmesg' command or a log 'file'.",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=Path("/var/log/syslog"),
        help="Path to log file if --source is set to 'file'.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output the summary in JSON format instead of human-readable text.",
    )

    args = parser.parse_args()

    # Fetch raw log lines based on selected source
    if args.source == "dmesg":
        log_lines = fetch_dmesg_logs()
    else:
        log_lines = fetch_file_logs(args.path)

    # Parse and aggregate
    events = parse_oom_events(log_lines)
    summary = summarize_events(events)

    # Output generation
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print("=== Linux OOM Killer Summary ===")
        print(f"Total OOM Events Detected: {summary['total_oom_events']}")
        print(f"Total Processes Terminated: {summary['total_victims_killed']}")
        print("\nVictim Breakdown:")
        if summary["victim_breakdown"]:
            for proc, count in summary["victim_breakdown"].items():
                print(f"  - {proc}: {count} time(s)")
        else:
            print("  None found.")

        if summary["events"]:
            print("\nDetailed Event Log:")
            for idx, event in enumerate(summary["events"], start=1):
                print(f"\n  Event #{idx}")
                print(f"    Trigger: {event['raw_trigger_line']}")
                print("    Victims:")
                for v in event["victims"]:
                    print(f"      -> PID: {v['pid']}, Name: {v['process_name']}")
        print("\n================================")

    # Exit with code 0 on successful execution
    sys.exit(0)


if __name__ == "__main__":
    main()
