#!/usr/bin/env python3
"""
TCP Port Reachability and Connection Latency Checker

This script tests TCP connectivity to one or more target hosts and ports,
measures the connection establishment latency (TCP 3-way handshake), and
outputs a detailed JSON summary suitable for monitoring, CI/CD pipelines,
or log ingestion by SRE/DevOps tooling.

Usage:
    python3 port_latency_probe.py --targets example.com:80 8.8.8.8:53 --timeout 2.0 --count 3
    python3 port_latency_probe.py --config targets.json
"""

import argparse
import json
import logging
import socket
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple


def setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )


def measure_tcp_latency(host: str, port: int, timeout: float) -> Tuple[bool, float, str]:
    """
    Measures TCP connection latency to a given host and port.
    Returns a tuple of (success: bool, latency_ms: float, error_message: str).
    """
    start_time = time.perf_counter()
    try:
        # Resolve hostname first to ensure DNS issues are captured separately if needed
        # and to avoid blocking inside create_connection if unresolvable.
        addr_info = socket.getaddrinfo(
            host, port, socket.AF_UNSPEC, socket.SOCK_STREAM
        )
        if not addr_info:
            return False, 0.0, "DNS resolution failed: no address info returned"

        # Use the first resolved address family/tuple
        family, socktype, proto, canonname, sockaddr = addr_info[0]

        with socket.socket(family, socktype, proto) as sock:
            sock.settimeout(timeout)
            sock.connect(sockaddr)

        end_time = time.perf_counter()
        latency_ms = (end_time - start_time) * 1000.0
        return True, round(latency_ms, 3), ""

    except socket.timeout:
        return False, 0.0, f"Connection timed out after {timeout}s"
    except socket.gaierror as e:
        return False, 0.0, f"DNS resolution error: {e}"
    except ConnectionRefusedError:
        return False, 0.0, "Connection refused"
    except OSError as e:
        return False, 0.0, f"OS error: {e}"
    except Exception as e:
        return False, 0.0, f"Unexpected error: {str(e)}"


def parse_target(target_str: str) -> Tuple[str, int]:
    """
    Parses a 'host:port' string into a (host, port) tuple.
    Raises ValueError on invalid formats.
    """
    if ":" not in target_str:
        raise ValueError(f"Invalid target format '{target_str}'. Expected host:port")

    # Handle IPv6 brackets if present, e.g., [2001:db8::1]:80
    if target_str.startswith("["):
        if "]:" not in target_str:
            raise ValueError(f"Invalid IPv6 target format '{target_str}'")
        host_part, port_part = target_str.rsplit("]:", 1)
        host = host_part.lstrip("[")
    else:
        host, port_part = target_str.rsplit(":", 1)

    try:
        port = int(port_part)
        if not (1 <= port <= 65535):
            raise ValueError()
    except ValueError:
        raise ValueError(f"Invalid port '{port_part}' in target '{target_str}'. Must be 1-65535")

    return host, port


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check TCP port reachability and connection latency, outputting JSON."
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Targets to check in 'host:port' format (e.g., localhost:80 10.0.0.1:443)",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=1,
        help="Number of probe attempts per target (default: 1)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=3.0,
        help="Connection timeout in seconds (default: 3.0)",
    )
    parser.add_argument(
        "-i",
        "--interval",
        type=float,
        default=1.0,
        help="Interval in seconds between multiple attempts to the same target (default: 1.0)",
    )
    parser.add_argument(
        "--config",
        type=str,
        help="Path to a JSON file containing a list of targets (array of strings or objects)",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Enable verbose logging to stderr"
    )

    args = parser.parse_args()
    setup_logging(args.verbose)
    logger = logging.getLogger("PortProbe")

    target_list: List[Tuple[str, int]] = []

    # Parse command line targets
    for t_str in args.targets:
        try:
            target_list.append(parse_target(t_str))
        except ValueError as e:
            logger.error(str(e))
            sys.exit(2)

    # Parse config file targets if provided
    if args.config:
        try:
            with open(args.config, "r", encoding="utf-8") as f:
                config_data = json.load(f)
                if isinstance(config_data, list):
                    for item in config_data:
                        if isinstance(item, str):
                            target_list.append(parse_target(item))
                        elif isinstance(item, dict) and "host" in item and "port" in item:
                            target_list.append((str(item["host"]), int(item["port"])))
                else:
                    logger.error("Config JSON root must be a list")
                    sys.exit(2)
        except Exception as e:
            logger.error(f"Failed to load or parse config file: {e}")
            sys.exit(2)

    if not target_list:
        logger.error("No valid targets specified. Use positional arguments or --config.")
        parser.print_help(sys.stderr)
        sys.exit(2)

    scan_timestamp = datetime.now(timezone.utc).isoformat()
    logger.info(f"Starting TCP probe across {len(target_list)} target(s), count={args.count}, timeout={args.timeout}s")

    results: List[Dict[str, Any]] = []
    global_success = True

    for host, port in target_list:
        target_record: Dict[str, Any] = {
            "host": host,
            "port": port,
            "attempts_requested": args.count,
            "attempts_completed": 0,
            "success_count": 0,
            "failure_count": 0,
            "success_rate_percent": 0.0,
            "latencies_ms": [],
            "min_latency_ms": None,
            "max_latency_ms": None,
            "avg_latency_ms": None,
            "attempts": [],
        }

        latencies = []

        for i in range(args.count):
            if i > 0 and args.interval > 0:
                time.sleep(args.interval)

            success, latency, err_msg = measure_tcp_latency(host, port, args.timeout)
            target_record["attempts_completed"] += 1

            attempt_detail = {
                "attempt": i + 1,
                "success": success,
            }

            if success:
                target_record["success_count"] += 1
                target_record["latencies_ms"].append(latency)
                latencies.append(latency)
                attempt_detail["latency_ms"] = latency
            else:
                target_record["failure_count"] += 1
                attempt_detail["error"] = err_msg
                global_success = False

            target_record["attempts"].append(attempt_detail)

        # Calculate statistics if there are successful connections
        if latencies:
            target_record["min_latency_ms"] = min(latencies)
            target_record["max_latency_ms"] = max(latencies)
            target_record["avg_latency_ms"] = round(sum(latencies) / len(latencies), 3)

        if target_record["attempts_completed"] > 0:
            rate = (target_record["success_count"] / target_record["attempts_completed"]) * 100.0
            target_record["success_rate_percent"] = round(rate, 2)

        results.append(target_record)

    summary_output = {
        "timestamp": scan_timestamp,
        "global_success": global_success,
        "total_targets": len(target_list),
        "results": results,
    }

    # Print raw JSON to stdout as required for monitoring / integration pipelines
    print(json.dumps(summary_output, indent=2))

    # Exit 0 if all probes to all targets succeeded entirely, exit 1 if any probe failed
    if global_success:
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    sys.exit(main())
