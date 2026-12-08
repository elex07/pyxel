#!/usr/bin/env python3
"""
Nginx Access Log Analyzer

Purpose:
    Analyzes Nginx access logs to report top client IPs, detect HTTP 5xx error spikes,
    and identify slow upstream responses. Designed for DevOps, SRE, and Linux SysAdmin
    workflows.

Usage:
    python3 nginx_access_log_analyzer.py /var/log/nginx/access.log --top-ips 10 --spike-threshold 5.0
"""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import logging
from pathlib import Path
import re
import sys

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("nginx_analyzer")

# Standard combined log format with optional upstream time:
# $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_time $upstream_response_time
LOG_PATTERN = re.compile(
    r'(?P<ip>[\d\.]+)\s+'
    r'-\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<bytes>\d+|-)\s+'
    r'"(?P<referer>[^"]*)"\s+'
    r'"(?P<agent>[^"]*)"\s*'
    r'(?P<request_time>[\d\.-]+)?\s*'
    r'(?P<upstream_time>[\d\.-]+)?'
)

def parse_log_line(line: str) -> dict:
    """Parses a single Nginx log line using regex."""
    match = LOG_PATTERN.match(line)
    if not match:
        return {}
    
    data = match.groupdict()
    
    # Normalize types
    try:
        data["status"] = int(data["status"])
    except (ValueError, TypeError):
        data["status"] = 0

    try:
        data["request_time"] = float(data["request_time"]) if data["request_time"] and data["request_time"] != '-' else 0.0
    except (ValueError, TypeError):
        data["request_time"] = 0.0

    try:
        # Upstream response time can sometimes be comma-separated for multiple upstreams, take the first or parse as float
        upstream = data["upstream_time"]
        if upstream and upstream != '-':
            if ',' in upstream:
                upstream = upstream.split(',')[0].strip()
            data["upstream_time"] = float(upstream)
        else:
            data["upstream_time"] = 0.0
    except (ValueError, TypeError):
        data["upstream_time"] = 0.0

    return data

def analyze_logs(file_path: Path, top_n: int, spike_threshold: float, slow_threshold: float) -> int:
    """Reads and analyzes the log file, printing out the structured report."""
    if not file_path.exists():
        logger.error("Log file not found: %s", file_path)
        return 1

    ip_counter = Counter()
    status_counter = Counter()
    
    # Time-based tracking for 5xx spikes (bucketed by minute)
    errors_by_minute = defaultdict(int)
    total_requests_by_minute = defaultdict(int)
    
    slow_requests = []

    logger.info("Starting analysis of log file: %s", file_path)
    
    line_count = 0
    parsed_count = 0

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line_count += 1
                parsed = parse_log_line(line.strip())
                if not parsed:
                    continue
                
                parsed_count += 1
                ip = parsed["ip"]
                status = parsed["status"]
                time_str = parsed["time"]
                upstream_time = parsed["upstream_time"]
                request = parsed["request"]

                ip_counter[ip] += 1
                status_counter[status] += 1

                # Extract minute bucket for spike detection (e.g., 10/Oct/2023:13:55)
                try:
                    time_part = time_str.split()[0]
                    # Format: 10/Oct/2023:13:55:04 -> 10/Oct/2023:13:55
                    minute_bucket = ":".join(time_part.split(":")[:2])
                except Exception:
                    minute_bucket = "unknown"

                total_requests_by_minute[minute_bucket] += 1

                if 500 <= status < 600:
                    errors_by_minute[minute_bucket] += 1

                if upstream_time >= slow_threshold:
                    slow_requests.append({
                        "time": time_str,
                        "ip": ip,
                        "request": request,
                        "status": status,
                        "upstream_time": upstream_time
                    })

    except IOError as e:
        logger.error("Failed to read log file: %s", e)
        return 2

    logger.info("Successfully parsed %d lines out of %d total lines.", parsed_count, line_count)

    # 1. Top Client IPs Report
    print("\n" + "="*50)
    print(f" TOP {top_n} CLIENT IPs")
    print("="*50)
    for ip, count in ip_counter.most_common(top_n):
        print(f"  {ip:<15} : {count} requests")

    # 2. HTTP Status Code Breakdown
    print("\n" + "="*50)
    print(" HTTP STATUS CODE DISTRIBUTION")
    print("="*50)
    for status, count in sorted(status_counter.items()):
        print(f"  Status {status} : {count}")

    # 3. HTTP 5xx Spikes Detection
    print("\n" + "="*50)
    print(f" HTTP 5xx SPIKE DETECTION (Threshold: >{spike_threshold}% of traffic/min)")
    print("="*50)
    
    spike_detected = False
    for minute, err_count in sorted(errors_by_minute.items()):
        total_reqs = total_requests_by_minute[minute]
        error_percentage = (err_count / total_reqs) * 100 if total_reqs > 0 else 0
        
        marker = ""
        if error_percentage >= spike_threshold:
            marker = " [SPIKE DETECTED]"
            spike_detected = True

        print(f"  Time: {minute} | Errors: {err_count}/{total_reqs} ({error_percentage:.2f}%){marker}")

    if not spike_detected:
        print("  No 5xx spikes exceeded the specified threshold.")

    # 4. Slow Upstream Latency Report
    print("\n" + "="*50)
    print(f" SLOW UPSTREAM REQUESTS (Threshold: >= {slow_threshold}s)")
    print("="*50)
    
    # Sort slow requests by upstream time descending
    slow_requests.sort(key=lambda x: x["upstream_time"], reverse=True)
    
    if not slow_requests:
        print("  No slow upstream requests found matching the criteria.")
    else:
        for idx, req in enumerate(slow_requests[:10], 1):
            print(f"  {idx}. Time: {req['time']}")
            print(f"     IP     : {req['ip']}")
            print(f"     Status : {req['status']}")
            print(f"     Upstream Time: {req['upstream_time']:.3f}s")
            print(f"     Request: {req['request']}")
            print("-" * 40)

    print("="*50)
    return 0

def main():
    parser = argparse.ArgumentParser(
        description="Analyze Nginx access logs for top IPs, 5xx error spikes, and slow upstream latency."
    )
    parser.add_argument(
        "logfile",
        type=Path,
        help="Path to the Nginx access log file"
    )
    parser.add_argument(
        "--top-ips",
        type=int,
        default=10,
        help="Number of top client IPs to display (default: 10)"
    )
    parser.add_argument(
        "--spike-threshold",
        type=float,
        default=5.0,
        help="Percentage of 5xx errors in a single minute to flag as a spike (default: 5.0%%)"
    )
    parser.add_argument(
        "--slow-threshold",
        type=float,
        default=1.0,
        help="Upstream response time threshold in seconds to flag as slow (default: 1.0s)"
    )

    args = parser.parse_args()

    exit_code = analyze_logs(
        file_path=args.logfile,
        top_n=args.top_ips,
        spike_threshold=args.spike_threshold,
        slow_threshold=args.slow_threshold
    )
    sys.exit(exit_code)

if __name__ == "__main__":
    main()
