#!/usr/bin/env python3
"""
AWS S3 Security Scanner
Purpose: Scans AWS S3 buckets for public access blocks, default encryption, 
         and versioning configuration to ensure compliance with SRE/DevOps standards.
Usage:
    python3 aws_ops/s3_public_bucket_scanner.py [--region REGION] [--profile PROFILE] [--output OUTPUT_FORMAT]
"""

import argparse
import sys
import json
import logging
from datetime import datetime
from pathlib import Path

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    print("Error: Required module 'boto3' is not installed.", file=sys.stderr)
    print("Install it via: pip install boto3", file=sys.stderr)
    sys.exit(1)

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("s3_security_scanner")


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Audit S3 buckets for public access blocks, encryption, and versioning."
    )
    parser.add_argument(
        "--region",
        type=str,
        default=None,
        help="AWS region to target (optional, defaults to AWS config/env)"
    )
    parser.add_argument(
        "--profile",
        type=str,
        default=None,
        help="AWS CLI profile to use"
    )
    parser.add_argument(
        "--output",
        choices=["json", "text"],
        default="text",
        help="Output format (default: text)"
    )
    return parser.parse_args()


def audit_bucket(s3_client, bucket_name: str) -> dict:
    """Audit a single S3 bucket for security configurations."""
    result = {
        "bucket_name": bucket_name,
        "public_access_block": False,
        "default_encryption": False,
        "versioning": False,
        "errors": []
    }

    # 1. Check Public Access Block
    try:
        pab_response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = pab_response.get("PublicAccessBlockConfiguration", {})
        # All four settings must be True for the bucket to be fully secured against public access
        if all([
            config.get("BlockPublicAcls", False),
            config.get("IgnorePublicAcls", False),
            config.get("BlockPublicPolicy", False),
            config.get("RestrictPublicBuckets", False)
        ]):
            result["public_access_block"] = True
    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code")
        if error_code == "NoSuchPublicAccessBlockConfiguration":
            result["public_access_block"] = False
        else:
            msg = f"Error checking public access block: {e}"
            logger.debug(f"[{bucket_name}] {msg}")
            result["errors"].append(msg)
    except Exception as e:
        msg = f"Unexpected error checking public access block: {e}"
        logger.debug(f"[{bucket_name}] {msg}")
        result["errors"].append(msg)

    # 2. Check Default Encryption
    try:
        enc_response = s3_client.get_bucket_encryption(Bucket=bucket_name)
        rules = enc_response.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        if rules:
            result["default_encryption"] = True
    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code")
        if error_code == "ServerSideEncryptionConfigurationNotFoundError":
            result["default_encryption"] = False
        else:
            msg = f"Error checking encryption: {e}"
            logger.debug(f"[{bucket_name}] {msg}")
            result["errors"].append(msg)
    except Exception as e:
        msg = f"Unexpected error checking encryption: {e}"
        logger.debug(f"[{bucket_name}] {msg}")
        result["errors"].append(msg)

    # 3. Check Versioning
    try:
        ver_response = s3_client.get_bucket_versioning(Bucket=bucket_name)
        status = ver_response.get("Status")
        if status == "Enabled":
            result["versioning"] = True
    except ClientError as e:
        msg = f"Error checking versioning: {e}"
        logger.debug(f"[{bucket_name}] {msg}")
        result["errors"].append(msg)
    except Exception as e:
        msg = f"Unexpected error checking versioning: {e}"
        logger.debug(f"[{bucket_name}] {msg}")
        result["errors"].append(msg)

    return result


def main() -> int:
    args = parse_arguments()

    # Initialize boto3 session
    session_kwargs = {}
    if args.profile:
        session_kwargs["profile_name"] = args.profile
    if args.region:
        session_kwargs["region_name"] = args.region

    try:
        session = boto3.Session(**session_kwargs)
        s3_client = session.client("s3")
    except Exception as e:
        logger.error(f"Failed to initialize AWS session: {e}")
        return 1

    logger.info("Starting S3 security audit across all buckets...")

    try:
        response = s3_client.list_buckets()
        buckets = response.get("Buckets", [])
    except (BotoCoreError, ClientError) as e:
        logger.error(f"Failed to list S3 buckets: {e}")
        return 2

    if not buckets:
        logger.info("No S3 buckets found in the account.")
        return 0

    audit_results = []
    has_failures = False

    for bucket in buckets:
        bucket_name = bucket["Name"]
        logger.debug(f"Auditing bucket: {bucket_name}")
        res = audit_bucket(s3_client, bucket_name)
        audit_results.append(res)
        
        # Determine if bucket fails baseline security standards
        if not res["public_access_block"] or not res["default_encryption"] or not res["versioning"] or res["errors"]:
            has_failures = True

    # Output formatting
    if args.output == "json":
        output_data = {
            "timestamp": datetime.utcnow().isoformat(),
            "total_buckets": len(audit_results),
            "results": audit_results
        }
        print(json.dumps(output_data, indent=2))
    else:
        print("\n" + "="*85)
        print(f"{'S3 BUCKET AUDIT REPORT':^85}")
        print("="*85)
        print(f"{'Bucket Name':<35} | {'Public Block':<12} | {'Encryption':<10} | {'Versioning':<10} | {'Errors'}")
        print("-" * 85)
        for res in audit_results:
            pab = "PASS" if res["public_access_block"] else "FAIL"
            enc = "PASS" if res["default_encryption"] else "FAIL"
            ver = "PASS" if res["versioning"] else "FAIL"
            err = "YES" if res["errors"] else "NO"
            print(f"{res['bucket_name']:<35} | {pab:<12} | {enc:<10} | {ver:<10} | {err}")
        print("="*85)

    # Return non-zero exit code if any security gaps or API errors were found
    if has_failures:
        logger.warning("Audit completed with security gaps or inspection errors found.")
        return 3

    logger.info("Audit completed successfully. All scanned buckets meet baseline requirements.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
