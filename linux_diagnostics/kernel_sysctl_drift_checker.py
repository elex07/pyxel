#!/usr/bin/env python3
"""
Module: kernel_sysctl_drift_checker.py
Purpose: Compares running Linux kernel sysctl parameters against a "golden"
         compliance baseline (JSON format, local file or remote URL), detecting
         drifts and optionally enforcing remediation.

Usage:
    python3 kernel_sysctl_drift_checker.py --baseline baseline.json [--remediate] [--output json]
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("sysctl_drift_checker")


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Detect and optionally remediate kernel sysctl parameter drift against a compliance baseline."
    )
    parser.add_argument(
        "--baseline",
        required=True,
        help="Path to local JSON baseline file or a valid HTTP/HTTPS URL."
    )
    parser.add_argument(
        "--remediate",
        action="store_true",
        help="Attempt to fix drifted parameters by applying baseline values dynamically."
    )
    parser.add_argument(
        "--output",
        choices=["text", "json"],
        default="text",
        help="Output format for drift results."
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Timeout in seconds for fetching remote baselines."
    )
    return parser.parse_args()


def load_baseline(source: str, timeout: int) -> Dict[str, Any]:
    """Load baseline configuration from a local file or remote URL."""
    baseline_data = {}
    if source.startswith(("http://", "https://")):
        logger.info("Fetching baseline from remote URL: %s", source)
        try:
            with urllib.request.urlopen(source, timeout=timeout) as response:
                if response.status != 200:
                    raise RuntimeError(f"HTTP status {response.status} received from {source}")
                content = response.read().decode("utf-8")
                baseline_data = json.loads(content)
        except Exception as e:
            logger.error("Failed to fetch remote baseline: %s", e)
            sys.exit(2)
    else:
        path = Path(source)
        if not path.is_file():
            logger.error("Local baseline file does not exist: %s", path)
            sys.exit(2)
        logger.info("Loading baseline from local file: %s", path)
        try:
            with path.open("r", encoding="utf-8") as f:
                baseline_data = json.load(f)
        except Exception as e:
            logger.error("Failed to parse local JSON baseline: %s", e)
            sys.exit(2)

    if not isinstance(baseline_data, dict):
        logger.error("Invalid baseline structure. Root must be a JSON object.")
        sys.exit(2)

    return baseline_data


def get_current_sysctls() -> Dict[str, str]:
    """Read all current sysctl parameters from the running kernel using sysctl command."""
    logger.info("Reading current system sysctl parameters...")
    try:
        # -a reads all values, -N suppresses values if needed, but we want key=value format without -N
        result = subprocess.run(
            ["sysctl", "-a"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
            check=False
        )
        if result.returncode != 0:
            # Some kernel parameters return permission denied or not supported, log warning but process output
            logger.warning("sysctl -a returned non-zero exit code: %s", result.stderr.strip())

        sysctls = {}
        for line in result.stdout.splitlines():
            # Typical format: net.ipv4.ip_forward = 0
            if " = " in line:
                key, val = line.split(" = ", 1)
                sysctls[key.strip()] = val.strip()
        return sysctls
    except FileNotFoundError:
        logger.error("The 'sysctl' binary was not found on this system.")
        sys.exit(3)
    except subprocess.TimeoutExpired:
        logger.error("Timeout expired while executing 'sysctl -a'.")
        sys.exit(3)
    except Exception as e:
        logger.error("Unexpected error executing 'sysctl': %s", e)
        sys.exit(3)


def apply_sysctl(key: str, value: Any) -> bool:
    """Apply a single sysctl parameter value."""
    str_value = str(value)
    logger.info("Remediating: setting %s = %s", key, str_value)
    try:
        result = subprocess.run(
            ["sysctl", f"{key}={str_value}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False
        )
        if result.returncode != 0:
            logger.error("Failed to set %s: %s", key, result.stderr.strip())
            return False
        return True
    except Exception as e:
        logger.error("Exception occurred while setting sysctl %s: %s", key, e)
        return False


def main() -> None:
    """Main entry point for sysctl drift detection and remediation."""
    if os.geteuid() != 0:
        logger.warning("Script is not running as root. Drift detection will work, but --remediate will likely fail.")

    args = parse_arguments()
    baseline = load_baseline(args.baseline, args.timeout)
    current_sysctls = get_current_sysctls()

    drifts: List[Dict[str, Any]] = []
    missing_params: List[str] = []

    for key, expected_val in baseline.items():
        expected_str = str(expected_val)
        if key not in current_sysctls:
            missing_params.append(key)
            drifts.append({
                "parameter": key,
                "expected": expected_str,
                "actual": "NOT_FOUND",
                "status": "MISSING"
            })
            continue

        actual_val = current_sysctls[key]
        if actual_val != expected_str:
            drifts.append({
                "parameter": key,
                "expected": expected_str,
                "actual": actual_val,
                "status": "DRIFTED"
            })

    remediation_results = {}
    if args.remediate and drifts:
        logger.info("Remediation requested. Applying baseline values to drifted/missing parameters...")
        for drift in drifts:
            if drift["status"] in ("DRIFTED", "MISSING"):
                success = apply_sysctl(drift["parameter"], drift["expected"])
                remediation_results[drift["parameter"]] = "SUCCESS" if success else "FAILED"

    report = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "total_baseline_params": len(baseline),
        "total_drifts_detected": len(drifts),
        "drifts": drifts,
        "remediation_applied": args.remediate,
        "remediation_results": remediation_results if args.remediate else None
    }

    if args.output == "json":
        print(json.dumps(report, indent=2))
    else:
        print("\n" + "=" * 60)
        print("KERNEL SYSCTL COMPLIANCE & DRIFT REPORT")
        print("=" * 60)
        print(f"Timestamp: {report['timestamp']}")
        print(f"Total Baseline Parameters Checked: {report['total_baseline_params']}")
        print(f"Drifts Detected: {report['total_drifts_detected']}")
        print("-" * 60)
        if drifts:
            for d in drifts:
                print(f"[!] Parameter : {d['parameter']}")
                print(f"    Status    : {d['status']}")
                print(f"    Expected  : {d['expected']}")
                print(f"    Actual    : {d['actual']}")
                if args.remediate:
                    res = remediation_results.get(d['parameter'], "SKIPPED")
                    print(f"    Remediate : {res}")
                print("-" * 60)
        else:
            print("[+] Success: No sysctl drifts detected against baseline.")
            print("=" * 60)

    # Exit code determination: non-zero if drifts are found (and not fully remediated or remediation wasn't run)
    if drifts:
        if args.remediate:
            # Check if any remediation failed
            failed_remediations = [k for k, v in remediation_results.items() if v == "FAILED"]
            if failed_remediations:
                sys.exit(1)
        else:
            sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
