#!/usr/bin/env python3
"""
Disk Space and Inode Usage Monitor with Threshold Alerts and Large File Scanner.

Usage:
    python3 disk_monitor.py [--path PATH] [--disk-warn PCT] [--disk-crit PCT]
                           [--inode-warn PCT] [--inode-crit PCT]
                           [--large-file-size MB] [--webhook URL] [--json]

This tool inspects mounted filesystems for disk space and inode utilization,
checks against configurable warning and critical thresholds, and can optionally
scan for abnormally large files within a specified directory path. Results
can be logged locally, output in JSON format, or dispatched to a webhook (e.g., Slack).
"""

import argparse
from datetime import datetime
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import urllib.error
import urllib.request

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("disk_monitor")


def send_webhook(webhook_url: str, payload: dict) -> None:
    """Send a JSON payload to a webhook URL with a timeout."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "SysAdmin-DiskMonitor/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            if response.status not in (200, 201, 204):
                logger.warning(
                    f"Webhook returned unexpected status code: {response.status}"
                )
    except urllib.error.URLError as e:
        logger.error(f"Failed to send webhook notification: {e.reason}")
    except Exception as e:
        logger.error(f"Unexpected error sending webhook: {e}")


def check_filesystems(
    disk_warn: float, disk_crit: float, inode_warn: float, inode_crit: float
) -> tuple:
    """Check all mounted filesystems for disk space and inode utilization.

    Returns a tuple of (status_code, list_of_findings).
    status_code: 0 = OK, 1 = Warning, 2 = Critical
    """
    findings = []
    max_status = 0

    # Retrieve mount points using standard shutil/os methodologies
    # On Linux, parsing /proc/mounts or using psutil is common, but standard library
    # shutil.disk_usage covers mounted paths. We check root and common mounts.
    checked_paths = set()

    # Determine paths to check based on system mount points
    mounts = []
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/mounts", "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2:
                        mount_point = parts[1]
                        fs_type = parts[2]
                        # Filter out virtual/pseudo filesystems
                        if fs_type not in {
                            "proc",
                            "sysfs",
                            "devpts",
                            "tmpfs",
                            "cgroup",
                            "cgroup2",
                            "pstore",
                            "bpf",
                            "hugetlbfs",
                            "mqueue",
                            "debugfs",
                            "tracefs",
                            "securityfs",
                            "configfs",
                            "fusectl",
                        }:
                            mounts.append(mount_point)
        except Exception as e:
            logger.warning(f"Could not read /proc/mounts: {e}. Falling back to '/'")
            mounts = ["/"]
    else:
        mounts = ["/"]

    for mount in mounts:
        if mount in checked_paths:
            continue
        checked_paths.add(mount)

        try:
            usage = shutil.disk_usage(mount)
        except PermissionError:
            logger.debug(f"Permission denied accessing mount point: {mount}")
            continue
        except OSError as e:
            logger.debug(f"OS error accessing mount point {mount}: {e}")
            continue

        disk_pct = (
            (usage.used / usage.total) * 100 if usage.total > 0 else 0.0
        )

        # Inode usage check (Linux specific via os.statvfs)
        inode_pct = 0.0
        try:
            st = os.statvfs(mount)
            total_inodes = st.f_files
            free_inodes = st.f_ffree
            if total_inodes > 0:
                used_inodes = total_inodes - free_inodes
                inode_pct = (used_inodes / total_inodes) * 100
        except Exception as e:
            logger.debug(f"Could not retrieve inode stats for {mount}: {e}")

        # Evaluate thresholds
        mount_status = "OK"
        status_code = 0

        if disk_pct >= disk_crit or inode_pct >= inode_crit:
            mount_status = "CRITICAL"
            status_code = 2
        elif disk_pct >= disk_warn or inode_pct >= inode_warn:
            mount_status = "WARNING"
            status_code = max(1, max_status)
        else:
            status_code = 0

        if status_code > max_status:
            max_status = status_code

        findings.append(
            {
                "mount": mount,
                "status": mount_status,
                "disk_total_gb": round(usage.total / (1024**3), 2),
                "disk_used_gb": round(usage.used / (1024**3), 2),
                "disk_usage_pct": round(disk_pct, 2),
                "inode_usage_pct": round(inode_pct, 2),
            }
        )

    return max_status, findings


def scan_large_files(target_path: str, min_size_mb: float) -> list:
    """Scan a target directory path for files exceeding the specified size."""
    large_files = []
    min_bytes = min_size_mb * 1024 * 1024
    target = Path(target_path)

    if not target.exists():
        logger.error(f"Scan target path does not exist: {target_path}")
        return large_files

    logger.info(
        f"Scanning directory '{target_path}' for files larger than {min_size_mb}MB..."
    )

    try:
        for root, dirs, files in os.walk(target):
            # Skip common pseudo or proc directories if inadvertently traversed
            if any(
                p in Path(root).parts
                for p in ["/proc", "/sys", "/dev", "/run", "/snap"]
            ):
                continue
            for file in files:
                filepath = Path(root) / file
                try:
                    # Resolve symlinks carefully or skip them to avoid double counting / loops
                    if filepath.is_symlink():
                        continue
                    file_size = filepath.stat().st_size
                    if file_size >= min_bytes:
                        large_files.append(
                            {
                                "path": str(filepath),
                                "size_mb": round(file_size / (1024 * 1024), 2),
                            }
                        )
                except (PermissionError, FileNotFoundError):
                    continue
                except OSError:
                    continue
    except Exception as e:
        logger.error(f"Error during large file scan of {target_path}: {e}")

    # Sort descending by size
    large_files.sort(key=lambda x: x["size_mb"], reverse=True)
    return large_files


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Disk space and inode usage monitor with threshold alerts and large file scanner."
    )
    parser.add_argument(
        "--path",
        default="/",
        help="Directory path to scan for large files (default: /)",
    )
    parser.add_argument(
        "--disk-warn",
        type=float,
        default=85.0,
        help="Disk space warning threshold percentage (default: 85.0)",
    )
    parser.add_argument(
        "--disk-crit",
        type=float,
        default=95.0,
        help="Disk space critical threshold percentage (default: 95.0)",
    )
    parser.add_argument(
        "--inode-warn",
        type=float,
        default=85.0,
        help="Inode usage warning threshold percentage (default: 85.0)",
    )
    parser.add_argument(
        "--inode-crit",
        type=float,
        default=95.0,
        help="Inode usage critical threshold percentage (default: 95.0)",
    )
    parser.add_argument(
        "--large-file-size",
        type=float,
        default=100.0,
        help="Minimum file size in MB to report in large file scan (default: 100.0)",
    )
    parser.add_argument(
        "--webhook",
        help="Webhook URL (e.g., Slack/Teams) to send alert notifications",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output final results exclusively in JSON format",
    )
    parser.add_argument(
        "--skip-large-scan",
        action="store_true",
        help="Skip the large file traversal scan for faster execution",
    )

    args = parser.parse_args()

    # Run filesystem evaluations
    exit_code, fs_findings = check_filesystems(
        args.disk_warn, args.disk_crit, args.inode_warn, args.inode_crit
    )

    # Run large file scan if requested
    large_files = []
    if not args.skip_large_scan:
        large_files = scan_large_files(args.path, args.large_file_size)

    report = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "overall_status": (
            "OK"
            if exit_code == 0
            else ("WARNING" if exit_code == 1 else "CRITICAL")
        ),
        "filesystems": fs_findings,
        "large_files_scanned_path": args.path,
        "large_files": large_files,
    }

    # Output handling
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"\n=== Disk & Inode Monitoring Report ({report['timestamp']}) ===")
        print(f"Overall Status: {report['overall_status']}")
        print("\nFilesystem Usage:")
        for fs in fs_findings:
            print(
                f"  - [{fs['status']}] Mount: {fs['mount']} | "
                f"Disk Used: {fs['disk_usage_pct']}% ({fs['disk_used_gb']}GB / {fs['disk_total_gb']}GB) | "
                f"Inode Used: {fs['inode_usage_pct']}%"
            )

        if not args.skip_large_scan:
            print(
                f"\nLarge Files Found (> {args.large_file_size}MB in {args.path}):"
            )
            if large_files:
                for lf in large_files[:20]:  # Limit console print to top 20
                    print(f"  - {lf['size_mb']} MB : {lf['path']}")
                if len(large_files) > 20:
                    print(
                        f"  ... and {len(large_files) - 20} more files omitted from console."
                    )
            else:
                print("  No files exceeding threshold found.")
        print("=========================================================\n")

    # Dispatch webhook if criteria met or if explicitly configured
    if args.webhook and exit_code > 0:
        logger.info(
            f"Dispatching alert notification to webhook (Status: {report['overall_status']})"
        )
        send_webhook(args.webhook, report)

    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        logger.info("Monitoring interrupted by user.")
        sys.exit(130)
    except Exception as e:
        logger.critical(f"Unhandled critical exception: {e}", exc_info=True)
        sys.exit(3)
