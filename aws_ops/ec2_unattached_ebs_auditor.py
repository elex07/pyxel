#!/usr/bin/env python3
"""
AWS Unattached EBS Volumes Auditor and Waste Calculator

This script audits all AWS EBS volumes within a specified region (or all regions)
to identify unattached volumes (status: 'available'). It calculates the estimated
monthly financial waste based on volume size, volume type, and standard AWS pricing.

Usage:
    python3 ec2_unattached_ebs_auditor.py [--region REGION] [--profile PROFILE] [--delete] [--output FILE]

Requirements:
    - Python 3.8+
    - boto3
"""

import argparse
import sys
import logging
from datetime import datetime
from typing import List, Dict, Any

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    print("Error: 'boto3' library is required. Install it via 'pip install boto3'.", file=sys.stderr)
    sys.exit(1)

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("EBSAuditor")

# Approximate monthly cost per GB for common EBS volume types (USD)
# Note: Actual pricing varies by region. These are standard baseline estimates.
EBS_PRICING_PER_GB_MONTH = {
    "gp2": 0.10,
    "gp3": 0.08,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.025,
    "standard": 0.05
}

DEFAULT_COST_PER_GB = 0.10  # Fallback estimate


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Audit AWS unattached EBS volumes and calculate monthly financial waste."
    )
    parser.add_argument(
        "--region",
        type=str,
        default=None,
        help="AWS region to audit (e.g., us-east-1). If omitted, audits all regions."
    )
    parser.add_argument(
        "--profile",
        type=str,
        default=None,
        help="AWS CLI profile name to use for authentication."
    )
    parser.add_argument(
        "--delete",
        action="store_true",
        help="Interactive flag to delete the identified unattached volumes. (USE WITH CAUTION)"
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Path to export audit results as a JSON file."
    )
    return parser.parse_args()


def get_regions(session: boto3.Session, target_region: str = None) -> List[str]:
    """Retrieve list of AWS regions to audit."""
    if target_region:
        return [target_region]
    try:
        ec2_client = session.client("ec2", region_name="us-east-1")
        regions = [region["RegionName"] for region in ec2_client.describe_regions()["Regions"]]
        return regions
    except (BotoCoreError, ClientError) as e:
        logger.error("Failed to fetch AWS regions: %s", e)
        sys.exit(2)


def calculate_monthly_cost(volume_type: str, size_gb: int) -> float:
    """Calculate estimated monthly cost for an EBS volume."""
    rate = EBS_PRICING_PER_GB_MONTH.get(volume_type, DEFAULT_COST_PER_GB)
    return round(size_gb * rate, 2)


def audit_region_volumes(session: boto3.Session, region: str) -> List[Dict[str, Any]]:
    """Audit unattached EBS volumes in a specific region."""
    unattached_volumes = []
    try:
        ec2_client = session.client("ec2", region_name=region)
        paginator = ec2_client.get_paginator("describe_volumes")
        
        filters = [{"Name": "status", "Values": ["available"]}]
        
        for page in paginator.paginate(Filters=filters):
            for vol in page.get("Volumes", []):
                vol_id = vol["VolumeId"]
                vol_type = vol["VolumeType"]
                size_gb = vol["Size"]
                create_time = vol["CreateTime"].isoformat()
                tags = {tag["Key"]: tag["Value"] for tag in vol.get("Tags", [])}
                
                monthly_waste = calculate_monthly_cost(vol_type, size_gb)
                
                volume_info = {
                    "VolumeId": vol_id,
                    "Region": region,
                    "VolumeType": vol_type,
                    "SizeGB": size_gb,
                    "CreateTime": create_time,
                    "MonthlyWasteUSD": monthly_waste,
                    "Tags": tags
                }
                unattached_volumes.append(volume_info)
                
    except (BotoCoreError, ClientError) as e:
        logger.error("Error auditing region %s: %s", region, e)
        
    return unattached_volumes


def delete_volumes(session: boto3.Session, volumes: List[Dict[str, Any]]) -> None:
    """Interactively delete specified unattached volumes."""
    print("\n--- WARNING: Volume Deletion Mode Enabled ---")
    confirm = input("Are you sure you want to permanently delete these unattached volumes? Type 'DELETE' to confirm: ")
    if confirm != "DELETE":
        logger.info("Deletion aborted by user.")
        return

    for vol in volumes:
        vol_id = vol["VolumeId"]
        region = vol["Region"]
        try:
            client = session.client("ec2", region_name=region)
            client.delete_volume(VolumeId=vol_id)
            logger.info("Successfully deleted volume %s in region %s", vol_id, region)
        except (BotoCoreError, ClientError) as e:
            logger.error("Failed to delete volume %s in region %s: %s", vol_id, region, e)


def main() -> int:
    """Main execution flow for the EBS auditor script."""
    args = parse_arguments()
    
    session_kwargs = {}
    if args.profile:
        session_kwargs["profile_name"] = args.profile
        
    try:
        session = boto3.Session(**session_kwargs)
        # Verify credentials early
        session.client("sts").get_caller_identity()
    except (BotoCoreError, ClientError) as e:
        logger.error("AWS Authentication failed: %s", e)
        return 2

    regions = get_regions(session, args.region)
    logger.info("Starting audit across %d region(s)...", len(regions))

    all_unattached_volumes = []
    for region in regions:
        logger.debug("Auditing region: %s", region)
        volumes = audit_region_volumes(session, region)
        if volumes:
            all_unattached_volumes.extend(volumes)

    total_waste = sum(vol["MonthlyWasteUSD"] for vol in all_unattached_volumes)
    total_gb = sum(vol["SizeGB"] for vol in all_unattached_volumes)

    print("\n" + "=" * 60)
    print("AWS UNATTACHED EBS VOLUMES AUDIT REPORT")
    print("=" * 60)
    print(f"Timestamp          : {datetime.utcnow().isoformat()}Z")
    print(f"Total Volumes Found: {len(all_unattached_volumes)}")
    print(f"Total Capacity     : {total_gb} GB")
    print(f"Estimated Waste    : ${total_waste:.2f} USD / month")
    print("=" * 60)

    if all_unattached_volumes:
        print("\nDetails:")
        for vol in all_unattached_volumes:
            name_tag = vol["Tags"].get("Name", "N/A")
            print(f" - [{vol['Region']}] {vol['VolumeId']} ({vol['VolumeType']}, {vol['SizeGB']}GB) "
                  f"| Name Tag: {name_tag} | Cost: ${vol['MonthlyWasteUSD']}/mo")
    else:
        print("\nNo unattached EBS volumes found. Good job keeping things clean!")

    if args.output:
        import json
        try:
            report_data = {
                "Timestamp": datetime.utcnow().isoformat(),
                "TotalVolumes": len(all_unattached_volumes),
                "TotalCapacityGB": total_gb,
                "EstimatedMonthlyWasteUSD": total_waste,
                "Volumes": all_unattached_volumes
            }
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=4)
            logger.info("Report successfully exported to %s", args.output)
        except IOError as e:
            logger.error("Failed to write output file: %s", e)

    if args.delete and all_unattached_volumes:
        delete_volumes(session, all_unattached_volumes)

    return 0


if __name__ == "__main__":
    sys.exit(main())
