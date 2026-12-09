#!/usr/bin/env python3
"""
Docker Dangling Resource Pruner
-------------------------------
A production-ready utility for DevOps and SREs to audit and clean up dangling 
Docker resources (images, volumes, and exited containers). Operates in a safe 
dry-run mode by default.

Usage:
    python3 docker_dangling_resource_pruner.py --help
    python3 docker_dangling_resource_pruner.py --dry-run
    python3 docker_dangling_resource_pruner.py --execute --prune-volumes
"""

import argparse
import json
import logging
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List

# Configure logging format for production reliability and log aggregation parsers
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
logger = logging.getLogger("docker_pruner")


def run_command(cmd: List[str], timeout: int = 60) -> str:
    """Executes a subprocess command safely with timeout and error handling."""
    logger.debug("Executing command: %s", " ".join(cmd))
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
            timeout=timeout,
        )
        return result.stdout.strip()
    except FileNotFoundError:
        logger.error("Command not found: %s. Is Docker installed and in PATH?", cmd[0])
        sys.exit(127)
    except subprocess.TimeoutExpired:
        logger.error("Command timed out after %d seconds: %s", timeout, " ".join(cmd))
        sys.exit(124)
    except subprocess.CalledProcessError as e:
        logger.error("Command failed with exit code %d: %s", e.returncode, " ".join(cmd))
        logger.error("STDERR: %s", e.stderr.strip())
        sys.exit(e.returncode)


def check_docker_daemon() -> None:
    """Verifies Docker daemon is running and accessible."""
    try:
        run_command(["docker", "info"], timeout=10)
    except Exception as e:
        logger.error("Docker daemon is unreachable or unresponsive: %s", e)
        sys.exit(1)


def get_exited_containers() -> List[Dict[str, Any]]:
    """Retrieves all exited containers with size and metadata."""
    output = run_command(["docker", "ps", "-a", "--filter", "status=exited", "--format", "{{json .}}"])
    containers = []
    for line in output.splitlines():
        if line.strip():
            try:
                containers.append(json.loads(line))
            except json.JSONDecodeError as jde:
                logger.warning("Failed to parse container JSON line: %s. Error: %s", line, jde)
    return containers


def get_dangling_images() -> List[Dict[str, Any]]:
    """Retrieves all dangling images (untagged)."""
    output = run_command(["docker", "images", "--filter", "dangling=true", "--format", "{{json .}}"])
    images = []
    for line in output.splitlines():
        if line.strip():
            try:
                images.append(json.loads(line))
            except json.JSONDecodeError as jde:
                logger.warning("Failed to parse image JSON line: %s. Error: %s", line, jde)
    return images


def get_unused_volumes() -> List[Dict[str, Any]]:
    """Retrieves all unused volumes not currently mounted by any container."""
    output = run_command(["docker", "volume", "ls", "--filter", "dangling=true", "--format", "{{json .}}"])
    volumes = []
    for line in output.splitlines():
        if line.strip():
            try:
                volumes.append(json.loads(line))
            except json.JSONDecodeError as jde:
                logger.warning("Failed to parse volume JSON line: %s. Error: %s", line, jde)
    return volumes


def parse_size_to_bytes(size_str: str) -> int:
    """Converts Docker human-readable sizes (e.g., '10MB', '2.5GB', '512B') to bytes."""
    if not size_str or size_str == "-":
        return 0
    
    size_str = size_str.upper().strip()
    multipliers = {
        'B': 1,
        'KB': 1024,
        'MB': 1024 ** 2,
        'GB': 1024 ** 3,
        'TB': 1024 ** 4,
    }
    
    for suffix, mult in multipliers.items():
        if size_str.endswith(suffix):
            try:
                numeric_part = float(size_str[:-len(suffix)].strip())
                return int(numeric_part * mult)
            except ValueError:
                return 0
    
    try:
        return int(float(size_str))
    except ValueError:
        return 0


def format_bytes_to_human(size_bytes: int) -> str:
    """Converts bytes to a human-readable string."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024 or unit == 'TB':
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.2f} B"


def audit_resources() -> Dict[str, Any]:
    """Audits target Docker resources and calculates potential space recovery."""
    logger.info("Auditing Docker environment for reclaimable assets...")
    
    exited_containers = get_exited_containers()
    dangling_images = get_dangling_images()
    unused_volumes = get_unused_volumes()

    # Calculate metrics
    container_count = len(exited_containers)
    image_count = len(dangling_images)
    volume_count = len(unused_volumes)

    # Estimate container sizes by inspecting them or using ps stats if available
    # Docker 'ps' output size calculation fallback
    total_reclaimable_bytes = 0

    image_bytes = 0
    for img in dangling_images:
        size_str = img.get("Size", "0B")
        image_bytes += parse_size_to_bytes(size_str)

    # Fetch total sizes for dangling volumes if accessible
    volume_bytes = 0
    for vol in unused_volumes:
        vol_name = vol.get("Name")
        if vol_name:
            try:
                inspect_out = run_command(["docker", "volume", "inspect", vol_name, "--format", "{{json .}}"])
                vol_data = json.loads(inspect_out)
                # UsageData might not be populated unless requested or supported by driver
                usage_data = vol_data.get("UsageData", {})
                if usage_data and "Size" in usage_data:
                    volume_bytes += usage_data.get("Size", 0)
            except Exception:
                pass  # Volume size introspection is best-effort

    total_reclaimable_bytes = image_bytes + volume_bytes

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "exited_containers": container_count,
            "dangling_images": image_count,
            "unused_volumes": volume_count,
            "estimated_reclaimable_bytes": total_reclaimable_bytes,
            "estimated_reclaimable_human": format_bytes_to_human(total_reclaimable_bytes)
        },
        "details": {
            "containers": [c.get("ID") for c in exited_containers],
            "images": [i.get("ID") for i in dangling_images],
            "volumes": [v.get("Name") for v in unused_volumes]
        }
    }

    return report


def execute_prune(options: Dict[str, bool]) -> None:
    """Executes the pruning operations based on specified options."""
    logger.info("Starting execution phase...")

    if options.get("containers"):
        logger.info("Pruning exited containers...")
        out = run_command(["docker", "container", "prune", "-f"])
        logger.info("Container prune output: %s", out)

    if options.get("images"):
        logger.info("Pruning dangling images...")
        out = run_command(["docker", "image", "prune", "-f"])
        logger.info("Image prune output: %s", out)

    if options.get("volumes"):
        logger.info("Pruning unused volumes...")
        out = run_command(["docker", "volume", "prune", "-f"])
        logger.info("Volume prune output: %s", out)

    logger.info("Pruning operations completed successfully.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Dry-run first Docker cleanup utility reporting reclaimable resources."
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Execute resource cleanup instead of performing a dry-run audit only (default: False)",
    )
    parser.add_argument(
        "--prune-volumes",
        action="store_true",
        help="Include unused volumes in the cleanup scope during execution",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output the audit report in structured JSON format",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging",
    )

    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    # Ensure environment is sane
    check_docker_daemon()

    # Perform audit
    report = audit_resources()

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("\n=== Docker Resource Audit Report ===")
        print(f"Timestamp: {report['timestamp']}")
        print(f"Exited Containers Found: {report['metrics']['exited_containers']}")
        print(f"Dangling Images Found:   {report['metrics']['dangling_images']}")
        print(f"Unused Volumes Found:    {report['metrics']['unused_volumes']}")
        print(f"Estimated Reclaimable:   {report['metrics']['estimated_reclaimable_human']}")
        print("====================================\n")

    if args.execute:
        logger.info("Execution flag detected. Proceeding with resource cleanup...")
        execute_prune({
            "containers": True,
            "images": True,
            "volumes": args.prune_volumes
        })
    else:
        logger.info("Dry-run mode active. No resources were modified or deleted.")
        if report['metrics']['exited_containers'] > 0 or report['metrics']['dangling_images'] > 0 or report['metrics']['unused_volumes'] > 0:
            logger.info("To apply cleanup, re-run with '--execute' (and optionally '--prune-volumes').")

    sys.exit(0)


if __name__ == "__main__":
    main()
