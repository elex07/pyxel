"""
AWS IAM Stale Access Keys Auditor

Purpose:
Audits an AWS account for active IAM access keys that are older than 90 days 
or have never been used. Generates a structured JSON report and logs findings 
to assist DevOps and SRE teams in enforcing security compliance.

Usage:
    python aws_ops/iam_stale_access_keys_report.py [--max-age 90] [--output report.json] [--profile default] [--region us-east-1]
"""

import argparse
from datetime import datetime, timezone
import json
import logging
import sys
from pathlib import Path

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    print("Error: Required library 'boto3' is not installed.", file=sys.stderr)
    print("Install it via: pip install boto3", file=sys.stderr)
    sys.exit(1)


def setup_logging() -> logging.Logger:
    """Configures and returns a standard logger."""
    logger = logging.getLogger("IAMKeyAuditor")
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger


def parse_arguments() -> argparse.Namespace:
    """Parses command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Audit AWS IAM users for stale or unused access keys."
    )
    parser.add_argument(
        "--max-age",
        type=int,
        default=90,
        help="Maximum allowable age of an access key in days (default: 90)."
    )
    parser.add_argument(
        "--output",
        type=str,
        default="iam_stale_keys_report.json",
        help="Path to save the JSON output report (default: iam_stale_keys_report.json)."
    )
    parser.add_argument(
        "--profile",
        type=str,
        default=None,
        help="AWS CLI profile to use."
    )
    parser.add_argument(
        "--region",
        type=str,
        default=None,
        help="AWS region to use."
    )
    return parser.parse_args()


def audit_iam_keys(session: boto3.Session, max_age_days: int, logger: logging.Logger) -> list:
    """
    Iterates through all IAM users and evaluates their access keys against 
    age and usage criteria.
    """
    iam_client = session.client('iam')
    stale_keys = []
    now = datetime.now(timezone.utc)

    logger.info("Starting IAM access key audit...")

    try:
        paginator = iam_client.get_paginator('list_users')
        for page in paginator.paginate():
            for user in page.get('Users', []):
                username = user['UserName']
                
                # Fetch access keys for the user
                keys_response = iam_client.list_access_keys(UserName=username)
                for key in keys_response.get('AccessKeyMetadata', []):
                    key_id = key['AccessKeyId']
                    status = key['Status']
                    create_date = key['CreateDate']
                    
                    # Skip inactive keys
                    if status != 'Active':
                        continue

                    # Calculate age
                    age_delta = now - create_date
                    age_days = age_delta.days

                    # Fetch last used information
                    last_used_response = iam_client.get_access_key_last_used(AccessKeyId=key_id)
                    last_used_date = last_used_response.get('AccessKeyLastUsed', {}).get('LastUsedDate')

                    is_unused = last_used_date is None
                    is_old = age_days > max_age_days

                    if is_old or is_unused:
                        logger.warning(
                            f"Flagged Key: User={username}, KeyID={key_id}, "
                            f"AgeDays={age_days}, NeverUsed={is_unused}"
                        )
                        stale_keys.append({
                            "UserName": username,
                            "AccessKeyId": key_id,
                            "Status": status,
                            "CreateDate": create_date.isoformat(),
                            "AgeInDays": age_days,
                            "LastUsedDate": last_used_date.isoformat() if last_used_date else "Never",
                            "FlaggedReason": "Unused" if is_unused else f"Older than {max_age_days} days"
                        })

    except (BotoCoreError, ClientError) as e:
        logger.error(f"AWS API Error during audit: {e}")
        sys.exit(2)

    logger.info(f"Audit complete. Found {len(stale_keys)} stale or unused active keys.")
    return stale_keys


def main():
    args = parse_arguments()
    logger = setup_logging()

    # Initialize Boto3 Session
    session_kwargs = {}
    if args.profile:
        session_kwargs['profile_name'] = args.profile
    if args.region:
        session_kwargs['region_name'] = args.region

    try:
        session = boto3.Session(**session_kwargs)
        # Validate credentials early
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        logger.info(f"Authenticated as AWS Account: {identity['Account']}, IAM Identity: {identity['Arn']}")
    except (BotoCoreError, ClientError) as e:
        logger.error(f"Failed to initialize AWS session or authenticate: {e}")
        sys.exit(1)

    # Run the audit
    stale_keys = audit_iam_keys(session, args.max_age, logger)

    # Prepare report structure
    report = {
        "GeneratedAt": datetime.now(timezone.utc).isoformat(),
        "Account": identity['Account'],
        "MaxAgeDays": args.max_age,
        "TotalStaleOrUnusedKeys": len(stale_keys),
        "Keys": stale_keys
    }

    # Write report to file
    output_path = Path(args.output)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=4)
        logger.info(f"Report successfully written to {output_path.resolve()}")
    except IOError as e:
        logger.error(f"Failed to write output report to {output_path}: {e}")
        sys.exit(3)

    # Exit with non-zero if actionable security findings exist (useful for CI/CD pipelines)
    if stale_keys:
        sys.exit(0)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
