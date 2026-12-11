#!/usr/bin/env python3
"""
Prometheus Alertmanager Maintenance Window Silencer

Purpose:
    Interacts with the Prometheus Alertmanager API to manage maintenance window silences.
    Allows listing active/pending silences, creating new silences based on matchers,
    and expiring (deleting) existing silences by their ID.

Usage:
    python3 prometheus_alert_silencer.py list --url http://localhost:9093
    python3 prometheus_alert_silencer.py create --url http://localhost:9093 \\
        --matcher alertname=HighCPUUsage --matcher environment=production \\
        --duration 2h --author "sre-bot" --comment "Scheduled maintenance"
    python3 prometheus_alert_silencer.py expire --url http://localhost:9093 \\
        --id <silence-uuid>
"""

import argparse
from datetime import datetime, timezone, timedelta
import json
import logging
import sys
import urllib.error
import urllib.parse
import urllib.request

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("alert-silencer")


def parse_duration(duration_str: str) -> timedelta:
    """Parse a simple duration string (e.g., 30m, 2h, 1d) into a timedelta."""
    unit = duration_str[-1].lower()
    try:
        value = int(duration_str[:-1])
    except ValueError:
        raise ValueError(f"Invalid duration format: '{duration_str}'. Use format like 30m, 2h, 1d.")

    if unit == 's':
        return timedelta(seconds=value)
    elif unit == 'm':
        return timedelta(minutes=value)
    elif unit == 'h':
        return timedelta(hours=value)
    elif unit == 'd':
        return timedelta(days=value)
    else:
        raise ValueError(f"Unknown time unit '{unit}'. Use s, m, h, or d.")


def parse_matchers(matcher_args: list) -> list:
    """Parse key=value matcher arguments into Alertmanager API matcher format."""
    matchers = []
    if not matcher_args:
        return matchers

    for m in matcher_args:
        if "=" not in m:
            raise ValueError(f"Invalid matcher format: '{m}'. Expected key=value.")
        key, val = m.split("=", 1)
        matchers.append({
            "name": key.strip(),
            "value": val.strip(),
            "isRegex": False,
            "isEqual": True
        })
    return matchers


def make_request(url: str, method: str = "GET", data: dict = None, timeout: int = 10) -> tuple:
    """Make an HTTP request to the Alertmanager API with proper error handling."""
    headers = {"Content-Type": "application/json"}
    body = json.dumps(data).encode("utf-8") if data else None

    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())

    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            response_body = response.read().decode("utf-8")
            if response_body:
                return response.status, json.loads(response_body)
            return response.status, {}
    except urllib.error.HTTPError as e:
        error_message = e.read().decode("utf-8", errors="ignore")
        logger.error("HTTP error occurred: %s - %s", e.code, error_message)
        sys.exit(1)
    except urllib.error.URLError as e:
        logger.error("Failed to connect to Alertmanager at %s: %s", url, e.reason)
        sys.exit(2)
    except TimeoutError:
        logger.error("Request to Alertmanager timed out after %s seconds", timeout)
        sys.exit(3)
    except json.JSONDecodeError:
        logger.error("Failed to parse JSON response from Alertmanager")
        sys.exit(4)


def list_silences(args):
    """List current silences from Alertmanager."""
    base_url = args.url.rstrip("/")
    url = f"{base_url}/api/v2/silences"

    logger.info("Fetching silences from %s", url)
    status, silences = make_request(url, method="GET", timeout=args.timeout)

    if not silences:
        logger.info("No active silences found.")
        return

    logger.info("Found %d silence(s):", len(silences))
    for s in silences:
        silence_id = s.get("id")
        status_state = s.get("status", {}).get("state", "unknown")
        starts_at = s.get("startsAt")
        ends_at = s.get("endsAt")
        created_by = s.get("createdBy")
        comment = s.get("comment")
        matchers = s.get("matchers", [])

        matcher_str = ", ".join([f"{m['name']}={m['value']}" for m in matchers])

        print(f"\nID: {silence_id}")
        print(f"  State:     {status_state}")
        print(f"  Created By:{created_by}")
        print(f"  Comment:   {comment}")
        print(f"  Starts:    {starts_at}")
        print(f"  Ends:      {ends_at}")
        print(f"  Matchers:  {matcher_str}")


def create_silence(args):
    """Create a new silence in Alertmanager."""
    base_url = args.url.rstrip("/")
    url = f"{base_url}/api/v2/silences"

    try:
        duration_td = parse_duration(args.duration)
    except ValueError as e:
        logger.error(e)
        sys.exit(5)

    try:
        matchers = parse_matchers(args.matcher)
    except ValueError as e:
        logger.error(e)
        sys.exit(5)

    if not matchers:
        logger.error("At least one matcher (--matcher key=value) is required to create a silence.")
        sys.exit(5)

    starts_at = datetime.now(timezone.utc)
    ends_at = starts_at + duration_td

    payload = {
        "matchers": matchers,
        "startsAt": starts_at.isoformat(),
        "endsAt": ends_at.isoformat(),
        "createdBy": args.author,
        "comment": args.comment
    }

    logger.info("Creating silence at %s", url)
    status, response = make_request(url, method="POST", data=payload, timeout=args.timeout)

    silence_id = response.get("silenceID")
    if silence_id:
        logger.info("Successfully created silence with ID: %s", silence_id)
        print(silence_id)
    else:
        logger.info("Successfully created silence. Response: %s", response)


def expire_silence(args):
    """Expire (delete) an existing silence by ID."""
    base_url = args.url.rstrip("/")
    url = f"{base_url}/api/v2/silence/{args.id}"

    logger.info("Expiring silence ID %s at %s", args.id, url)
    make_request(url, method="DELETE", timeout=args.timeout)
    logger.info("Successfully expired/deleted silence ID: %s", args.id)


def main():
    parser = argparse.ArgumentParser(
        description="Manage Prometheus Alertmanager maintenance window silences."
    )
    parser.add_argument(
        "--url",
        default="http://localhost:9093",
        help="Base URL of the Alertmanager API (default: http://localhost:9093)"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP request timeout in seconds (default: 10)"
    )

    subparsers = parser.add_subparsers(dest="command", required=True, help="Sub-command to execute")

    # List command
    subparsers.add_parser("list", help="List all current silences")

    # Create command
    create_parser = subparsers.add_parser("create", help="Create a new maintenance silence")
    create_parser.add_argument(
        "-m", "--matcher",
        action="append",
        required=True,
        help="Alert matcher in key=value format (can be specified multiple times)"
    )
    create_parser.add_argument(
        "-d", "--duration",
        default="1h",
        help="Duration of the silence (e.g., 30m, 2h, 1d) (default: 1h)"
    )
    create_parser.add_argument(
        "-c", "--comment",
        default="Routine maintenance window",
        help="Comment describing the reason for the silence"
    )
    create_parser.add_argument(
        "-a", "--author",
        default="devops-engineer",
        help="Author/creator username for the silence"
    )

    # Expire command
    expire_parser = subparsers.add_parser("expire", help="Expire (delete) an existing silence by ID")
    expire_parser.add_argument(
        "--id",
        required=True,
        help="UUID of the silence to expire"
    )

    args = parser.parse_args()

    if args.command == "list":
        list_silences(args)
    elif args.command == "create":
        create_silence(args)
    elif args.command == "expire":
        expire_silence(args)
    else:
        parser.print_help()
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
