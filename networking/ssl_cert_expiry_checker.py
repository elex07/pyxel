#!/usr/bin/env python3
"""
TLS Certificate Expiration Scanner

Purpose:
    Scans a list of HTTPS endpoints (or a single endpoint) to check their TLS certificate
    expiration dates, issuer details, and common names. Supports warning thresholds,
    JSON output for automation pipelines, and proper exit codes for monitoring/CI/CD.

Usage:
    python3 ssl_cert_expiry_checker.py --endpoints https://example.com https://internal.local:8443
    python3 ssl_cert_expiry_checker.py --file endpoints.txt --warning-days 30 --json
"""

import argparse
import json
import logging
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("ssl_checker")


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Scan TLS certificates for expiration and metadata."
    )
    parser.add_argument(
        "--endpoints",
        nargs="+",
        help="List of HTTPS endpoints to check (e.g., https://example.com https://api.internal:8443)"
    )
    parser.add_argument(
        "--file",
        type=Path,
        help="Path to a file containing a list of endpoints, one per line."
    )
    parser.add_argument(
        "--warning-days",
        type=int,
        default=30,
        help="Number of days before expiration to trigger a warning status (default: 30)."
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0)."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format."
    )
    return parser.parse_args()


def load_endpoints(endpoints_arg, file_arg):
    """Load and normalize endpoints from CLI arguments and/or a file."""
    endpoints = []
    
    if endpoints_arg:
        endpoints.extend(endpoints_arg)
        
    if file_arg:
        if not file_arg.is_file():
            logger.error("Endpoint file not found: %s", file_arg)
            sys.exit(2)
        try:
            with open(file_arg, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        endpoints.append(line)
        except OSError as e:
            logger.error("Failed to read endpoint file %s: %s", file_arg, e)
            sys.exit(2)
            
    # Deduplicate while preserving order
    seen = set()
    unique_endpoints = []
    for ep in endpoints:
        if ep not in seen:
            seen.add(ep)
            unique_endpoints.load = unique_endpoints.append(ep) if hasattr(unique_endpoints, 'append') else None
            # Standard list append
            if ep not in unique_endpoints:
                unique_endpoints.append(ep)
                
    return unique_endpoints


def parse_endpoint(endpoint):
    """Parse host and port from a URL or host:port string."""
    if "://" not in endpoint:
        endpoint = "https://" + endpoint
        
    parsed = urlparse(endpoint)
    host = parsed.hostname
    port = parsed.port
    
    if not host:
        raise ValueError(f"Invalid endpoint format: {endpoint}")
        
    if not port:
        port = 443 if parsed.scheme == "https" else 8443
        
    return host, port


def get_certificate_details(host, port, timeout):
    """Connect to the host and retrieve the peer certificate details."""
    context = ssl.create_default_context()
    # Note: We intentionally use default context to validate trust chains, 
    # but we catch verification errors to report them rather than crashing.
    
    address = (host, port)
    try:
        with socket.create_connection(address, timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                return cert, None
    except ssl.SSLError as e:
        return None, f"SSL Error: {e.reason} - {e.strerror}"
    except socket.timeout:
        return None, f"Connection timed out after {timeout} seconds"
    except OSError as e:
        return None, f"Network error: {e.strerror}"
    except Exception as e:
        return None, f"Unexpected error: {str(e)}"


def extract_cert_info(cert):
    """Extract required fields from the raw certificate dictionary."""
    # Expiration date
    not_after_str = cert.get("notAfter")
    not_after_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    
    # Issuance date
    not_before_str = cert.get("notBefore")
    not_before_dt = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    
    # Subject Common Name / Subject Alternative Names
    subject = dict(x[0] for x in cert.get("subject", []))
    common_name = subject.get("commonName", "Unknown")
    
    # Issuer
    issuer = dict(x[0] for x in cert.get("issuer", []))
    issuer_org = issuer.get("organizationName", issuer.get("commonName", "Unknown"))
    
    # SANs
    subject_alt_names = [val for sub_type, val in cert.get("subjectAltName", []) if sub_type == "DNS"]
    
    return {
        "common_name": common_name,
        "issuer": issuer_org,
        "not_before": not_before_dt.isoformat(),
        "not_after": not_after_dt.isoformat(),
        "expiration_date": not_after_dt,
        "san_dns": subject_alt_names
    }


def main():
    """Main execution flow."""
    args = parse_arguments()
    
    endpoints = load_endpoints(args.endpoints, args.file)
    if not endpoints:
        logger.error("No endpoints provided. Use --endpoints or --file.")
        sys.exit(2)
        
    results = []
    has_critical_failure = False
    
    for endpoint in endpoints:
        result_entry = {
            "endpoint": endpoint,
            "status": "UNKNOWN",
            "days_remaining": None,
            "error": None,
            "details": {}
        }
        
        try:
            host, port = parse_endpoint(endpoint)
        except ValueError as e:
            result_entry["status"] = "ERROR"
            result_entry["error"] = str(e)
            has_critical_failure = True
            results.append(result_entry)
            continue
            
        cert, err = get_certificate_details(host, port, args.timeout)
        if err:
            result_entry["status"] = "ERROR"
            result_entry["error"] = err
            has_critical_failure = True
        else:
            try:
                cert_info = extract_cert_info(cert)
                now = datetime.now(timezone.utc)
                delta = cert_info["expiration_date"] - now
                days_remaining = delta.days
                
                result_entry["days_remaining"] = days_remaining
                result_entry["details"] = {
                    "common_name": cert_info["common_name"],
                    "issuer": cert_info["issuer"],
                    "not_before": cert_info["not_before"],
                    "not_after": cert_info["not_after"],
                    "san_dns": cert_info["san_dns"]
                }
                
                if days_remaining < 0:
                    result_entry["status"] = "EXPIRED"
                    has_critical_failure = True
                elif days_remaining <= args.warning_days:
                    result_entry["status"] = "WARNING"
                else:
                    result_entry["status"] = "OK"
            except Exception as e:
                result_entry["status"] = "ERROR"
                result_entry["error"] = f"Failed to parse certificate payload: {str(e)}"
                has_critical_failure = True
                
        results.append(result_entry)
        
    # Output formatting
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print("\n" + "=" * 80)
        print(f"{'ENDPOINT':<30} | {'STATUS':<10} | {'DAYS LEFT':<10} | {'ISSUER / ERROR'}")
        print("-" * 80)
        for res in results:
            ep = res["endpoint"]
            status = res["status"]
            days = str(res["days_remaining"]) if res["days_remaining"] is not None else "N/A"
            info = res["error"] if res["error"] else res["details"].get("issuer", "")
            print(f"{ep:<30} | {status:<10} | {days:<10} | {info}")
        print("=" * 80 + "\n")
        
    # Exit with non-zero code if any certificate is expired, erroneous, or in warning status (optional based on preference)
    # Here we exit non-zero on structural failures or expired certs. Warnings can be adjusted.
    if has_critical_failure:
        sys.exit(1)
        
    # Also check if any warnings exist to optionally flag monitoring systems
    if any(r["status"] == "WARNING" for r in results):
        # Exit code 2 can be used to represent warning states if required, 
        # but standard is 0 unless strict compliance is enforced.
        pass
        
    sys.exit(0)


if __name__ == "__main__":
    main()
