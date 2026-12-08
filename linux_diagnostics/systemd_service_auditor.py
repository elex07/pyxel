#!/usr/bin/env python3
"""
Systemd Unit Health Checker and Journald Error Reporter

Purpose:
    Inspects systemd for failed services and queries journald for recent high-severity
    errors within a specified timeframe. Designed for DevOps/SRE monitoring pipelines,
    cron jobs, or alerting scripts.

Usage:
    python3 system_health_checker.py [--json] [--hours HOURS] [--max-errors MAX]
"""

import argparse
import datetime
import json
import logging
import subprocess
import sys
from typing import Any, Dict, List

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("system-health-checker")


def run_command(cmd: List[str], timeout: int = 15) -> str:
    """Execute a shell command with a timeout and return stdout."""
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=True,
        )
        return result.stdout
    except subprocess.TimeoutExpired:
        logger.error(f"Command timed out: {' '.join(cmd)}")
        sys.exit(2)
    except subprocess.CalledProcessError as e:
        logger.error(f"Command failed ({e.returncode}): {' '.join(cmd)}\nStderr: {e.stderr.strip()}")
        sys.exit(2)
    except FileNotFoundError:
        logger.error(f"Required command not found on system: {cmd[0]}")
        sys.exit(2)


def get_failed_services() -> List[Dict[str, str]]:
    """Query systemd for failed units using systemctl."""
    cmd = ["systemctl", "list-units", "--state=failed", "--no-legend", "--output=json"]
    stdout = run_command(cmd)
    
    try:
        units = json.loads(stdout) if stdout.strip() else []
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse systemctl JSON output: {e}")
        sys.exit(2)

    failed_services = []
    for unit in units:
        failed_services.append({
            "unit": unit.get("unit", "unknown"),
            "load": unit.get("load", "unknown"),
            "active": unit.get("active", "unknown"),
            "sub": unit.get("sub", "unknown"),
            "description": unit.get(
                "description", unit.get("unit", "No description")
            ),
        })
    return failed_services


def get_recent_journal_errors(hours: int, max_errors: int) -> List[Dict[str, str]]:
    """Query journald for recent errors (priority <= 3: err) using journalctl."""
    since_time = f"-{hours}h"
    cmd = [
        "journalctl",
        f"--since={since_time}",
        "-p", "err",
        "--output=json",
        "--no-tail",
    ]
    
    # We cap the output line processing or rely on journalctl if possible, 
    # but journalctl json outputs one JSON object per line.
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=True,
        )
    except subprocess.TimeoutExpired:
        logger.error("journalctl command timed out.")
        sys.exit(2)
    except subprocess.CalledProcessError as e:
        logger.error(f"journalctl failed: {e.stderr.strip()}")
        sys.exit(2)

    errors = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            # Convert monotonic or microsecond timestamp if needed, or grab text
            timestamp = entry.get("__REALTIME_TIMESTAMP")
            if timestamp:
                dt = datetime.datetime.fromtimestamp(int(timestamp) / 1000000.0, tz=datetime.timezone.utc)
                time_str = dt.isoformat()
            else:
                time_str = "unknown"

            errors.append({
                "timestamp": time_str,
                "hostname": entry.get("_HOSTNAME", "unknown"),
                "service": entry.get("SYSLOG_IDENTIFIER", entry.get("_SYSTEMD_UNIT", "unknown")),
                "message": entry.get("MESSAGE", "No message provided"),
            })
            
            if len(errors) >= max_errors:
                break
        except json.JSONDecodeError:
            continue

    return errors


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Check health of systemd services and retrieve recent journald errors."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format instead of human-readable text.",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=1,
        help="Number of hours in the past to query journald for errors (default: 1).",
    )
    parser.add_argument(
        "--max-errors",
        type=int,
        default=50,
        help="Maximum number of journal errors to report (default: 50).",
    )
    parser.add_argument(
        "--fail-on-errors",
        action="store_true",
        help="Exit with non-zero status if any journal errors are found (default: fail only on failed services).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    logger.info("Gathering systemd health metrics...")
    failed_services = get_failed_services()
    journal_errors = get_recent_journal_errors(args.hours, args.max_errors)

    health_report = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "failed_services_count": len(failed_services),
        "failed_services": failed_services,
        "journal_errors_count": len(journal_errors),
        "journal_errors": journal_errors,
    }

    if args.json:
        print(json.dumps(health_report, indent=2))
    else:
        print("=== System Health Report ===")
        print(f"Timestamp: {health_report['timestamp']}")
        print(f"\n[Failed Systemd Services]: {len(failed_services)}")
        if failed_services:
            for svc in failed_services:
                print(f"  - Unit: {svc['unit']}")
                print(f"    Description: {svc['description']}")
                print(f"    State: Active={svc['active']}, Sub={svc['sub']}")
        else:
            print("  None. All systems nominal.")

        print(f"\n[Recent Journald Errors (Last {args.hours}h)]: {len(journal_errors)}")
        if journal_errors:
            for err in journal_errors:
                print(f"  - [{err['timestamp']}] ({err['service']}): {err['message']}")
        else:
            print("  None. No high-severity errors logged.")
        print("============================")

    # Determine exit code
    has_failures = len(failed_services) > 0
    if args.fail_on_errors and len(journal_errors) > 0:
        has_failures = True

    if has_failures:
        logger.warning("Health check completed with failures detected.")
        sys.exit(1)
    else:
        logger.info("Health check completed successfully with zero critical issues.")
        sys.exit(0)


if __name__ == "__main__":
    main()
