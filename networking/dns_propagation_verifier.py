#!/usr/bin/env python3
"""
DNS Propagation Verifier
------------------------
A robust DevOps/SRE utility to verify and compare DNS records (A, CNAME, TXT)
across multiple public and custom resolvers simultaneously to detect propagation
delays or inconsistencies.

Usage:
    python3 dns_propagation_verifier.py --domain example.com --type A
    python3 dns_propagation_verifier.py --domain example.com --type TXT --expected "v=spf1 include:mail.example.com ~all"
    python3 dns_propagation_verifier.py --domain cname.example.com --type CNAME --resolvers 8.8.8.8,1.1.1.1,9.9.9.9
"""

import argparse
import sys
import logging
import socket
from concurrent.futures import ThreadPoolExecutor, asChild
from datetime import datetime

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("dns_verifier")

# Fallback check for dnspython library
try:
    import dns.resolver
    DNSPYTHON_AVAILABLE = True
except ImportError:
    DNSPYTHON_AVAILABLE = False

DEFAULT_RESOLVERS = [
    "8.8.8.8",    # Google Primary
    "8.8.4.4",    # Google Secondary
    "1.1.1.1",    # Cloudflare Primary
    "1.0.0.1",    # Cloudflare Secondary
    "9.9.9.9",    # Quad9 Primary
    "208.67.222.222"  # OpenDNS Primary
]

def query_dns(domain: str, record_type: str, resolver_ip: str, timeout: float = 3.0) -> dict:
    """
    Queries a specific DNS resolver for a given domain and record type.
    Returns a dictionary with the results or error details.
    """
    start_time = datetime.utcnow()
    result = {
        "resolver": resolver_ip,
        "domain": domain,
        "type": record_type.upper(),
        "success": False,
        "answers": [],
        "error": None,
        "latency_ms": 0.0
    }

    if DNSPYTHON_AVAILABLE:
        try:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = [resolver_ip]
            resolver.timeout = timeout
            resolver.lifetime = timeout
            
            answers = resolver.resolve(domain, record_type.upper())
            result["answers"] = sorted([str(r).strip('"') for r in answers])
            result["success"] = True
        except dns.resolver.NXDOMAIN:
            result["error"] = "NXDOMAIN (Domain does not exist)"
        except dns.resolver.NoAnswer:
            result["error"] = "No Answer (Record type not found)"
        except dns.resolver.Timeout:
            result["error"] = "Query Timeout"
        except Exception as e:
            result["error"] = str(e)
    else:
        # Fallback to standard socket/getaddrinfo where applicable (Limited to A/AAAA)
        try:
            if record_type.upper() in ["A", "AAAA"]:
                # Standard socket doesn't allow custom resolvers easily without external libs,
                # so we fallback to standard resolution pointing out the limitation.
                if record_type.upper() == "A":
                    fam = socket.AF_INET
                else:
                    fam = socket.AF_INET6
                
                socket.setdefaulttimeout(timeout)
                addr_info = socket.getaddrinfo(domain, None, fam)
                ips = sorted(list(set(item[4][0] for item in addr_info)))
                result["answers"] = ips
                result["success"] = True
            else:
                result["error"] = "Non-A/AAAA queries require 'dnspython' package. Run: pip install dnspython"
        except socket.gaierror as ge:
            result["error"] = f"Socket error: {ge}"
        except Exception as e:
            result["error"] = str(e)

    duration = (datetime.utcnow() - start_time).total_seconds() * 1000.0
    result["latency_ms"] = round(duration, 2)
    return result

def main():
    parser = argparse.ArgumentParser(
        description="Verify and compare DNS records across multiple resolvers for propagation checks."
    )
    parser.add_argument(
        "--domain", "-d",
        required=True,
        help="Target domain name to query (e.g., example.com)"
    )
    parser.add_argument(
        "--type", "-t",
        default="A",
        choices=["A", "AAAA", "CNAME", "TXT", "MX", "NS"],
        help="DNS record type to query (default: A)"
    )
    parser.add_argument(
        "--resolvers", "-r",
        default=",".join(DEFAULT_RESOLVERS),
        help="Comma-separated list of resolver IPs to query (default: public major resolvers)"
    )
    parser.add_argument(
        "--expected", "-e",
        default=None,
        help="Expected record value (if provided, script validates consistency against this value)"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="Timeout in seconds for individual DNS queries (default: 3.0)"
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with non-zero status if any resolver fails or returns mismatched results"
    )

    args = parser.parse_args()

    if not DNSPYTHON_AVAILABLE and args.type.upper() not in ["A", "AAAA"]:
        logger.error("The 'dnspython' library is required for non-A/AAAA record queries.")
        logger.error("Please install it using: pip install dnspython")
        sys.exit(2)

    resolvers = [r.strip() for r in args.resolvers.split(",") if r.strip()]
    
    logger.info(f"Starting DNS verification for {args.domain} (Type: {args.type.upper()})")
    logger.info(f"Querying {len(resolvers)} resolvers...")

    results = []
    with ThreadPoolExecutor(max_workers=len(resolvers)) as executor:
        futures = {
            executor.submit(query_dns, args.domain, args.type, resolver, args.timeout): resolver
            for resolver in resolvers
        }
        for future in futures:
            try:
                data = future.result()
                results.append(data)
            except Exception as exc:
                resolver_ip = futures[future]
                logger.error(f"Resolver {resolver_ip} generated an exception: {exc}")
                results.append({
                    "resolver": resolver_ip,
                    "domain": args.domain,
                    "type": args.type.upper(),
                    "success": False,
                    "answers": [],
                    "error": str(exc),
                    "latency_ms": 0.0
                })

    print("\n" + "="*80)
    print(f"{'RESOLVER':<18} | {'STATUS':<8} | {'LATENCY':<10} | {'ANSWERS / ERROR'}")
    print("="*80)

    all_match = True
    any_failure = False
    unique_answers = set()

    for res in results:
        status = "SUCCESS" if res["success"] else "FAILED"
        latency = f"{res['latency_ms']}ms"
        if res["success"]:
            ans_str = ", ".join(res["answers"])
            unique_answers.add(tuple(res["answers"]))
        else:
            ans_str = f"ERROR: {res['error']}"
            any_failure = True

        print(f"{res['resolver']:<18} | {status:<8} | {latency:<10} | {ans_str}")

    print("="*80)

    # Consistency analysis
    if len(unique_answers) > 1:
        logger.warning("INCONSISTENCY DETECTED: Different resolvers returned different record sets!")
        all_match = False
    elif len(unique_answers) == 1:
        logger.info("Propagation Status: CONSISTENT across all responding resolvers.")
    else:
        logger.error("No successful responses received from any resolver.")
        all_match = False

    # Expected value validation
    if args.expected:
        expected_cleaned = args.expected.strip().strip('"')
        logger.info(f"Validating against expected value: '{expected_cleaned}'")
        matched_expected = False
        for ans_tuple in unique_answers:
            if any(expected_cleaned.lower() in ans.lower() for ans in ans_tuple):
                matched_expected = True
                break
        
        if matched_expected:
            logger.info("SUCCESS: Expected value found in DNS responses.")
        else:
            logger.error("MISMATCH: Expected value NOT found in DNS responses.")
            all_match = False

    # Exit code determination
    if any_failure and args.strict:
        sys.exit(1)
    if not all_match and args.strict:
        sys.exit(2)

    sys.exit(0)

if __name__ == "__main__":
    main()
