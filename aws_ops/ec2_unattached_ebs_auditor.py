#!/usr/bin/env python3
"""
AWS Unattached EBS Volumes Auditor and Waste Calculator

Purpose:
    Identifies all unattached Amazon EBS volumes across specified AWS regions
    and calculates the estimated monthly financial waste based on volume types
    and sizes.

Usage:
    python3 aws_ops/ec2_unattached_ebs_auditor.py [--regions us-east-1 us-west-2] [--profile default] [--output json]
"""

import argparse
import json
import logging
import sys
import boto3
from botocore.exceptions import BotoCoreError, ClientError

# Estimated baseline monthly cost per GB (USD) for standard EBS volume types.
# Note: Actual costs vary by AWS Region and pricing tiers. These are approximations for auditing.
EBS_PRICING_PER_GB_MONTH = {
    'gp2': 0.10,
    'gp3': 0.08,
    'io1': 0.125,
    'io2': 0.125,
    'st1': 0.045,
    'sc1': 0.025,
    'standard': 0.05
}

def setup_logging():
    """Configures logging format and severity."""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(message)s',
        handlers=[logging.StreamHandler(sys.stdout)]
    )

def estimate_monthly_cost(volume_type, size_gb):
    """Calculates estimated monthly cost for a given volume type and size."""
    rate = EBS_PRICING_PER_GB_MONTH.get(volume_type, 0.10)  # Default fallback to gp2 equivalent rate
    return round(size_gb * rate, 2)

def audit_region_volumes(region, profile_name):
    """Audits a single AWS region for unattached EBS volumes."""
    session_kwargs = {'region_name': region}
    if profile_name:
        session_kwargs['profile_name'] = profile_name

    try:
        session = boto3.Session(**session_kwargs)
        ec2 = session.client('ec2')
        
        logging.info("Scanning region %s for unattached EBS volumes...", region)
        
        # Filter for volumes with status 'available' (unattached)
        paginator = ec2.get_paginator('describe_volumes')
        page_iterator = paginator.paginate(
            Filters=[{'Name': 'status', 'Values': ['available']}]
        )

        region_volumes = []
        for page in page_iterator:
            for vol in page['Volumes']:
                vol_id = vol['VolumeId']
                vol_type = vol['VolumeType']
                size = vol['Size']
                create_time = vol['CreateTime'].isoformat()
                
                monthly_cost = estimate_monthly_cost(vol_type, size)
                
                # Extract tags if available
                tags = {tag['Key']: tag['Value'] for tag in vol.get('Tags', [])}
                name_tag = tags.get('Name', 'N/A')

                region_volumes.append({
                    'VolumeId': vol_id,
                    'Region': region,
                    'Name': name_tag,
                    'VolumeType': vol_type,
                    'SizeGB': size,
                    'CreateTime': create_time,
                    'EstimatedMonthlyCostUSD': monthly_cost,
                    'Tags': tags
                })

        return region_volumes

    except (BotoCoreError, ClientError) as e:
        logging.error("AWS API error in region %s: %s", region, e)
        return []
    except Exception as e:
        logging.error("Unexpected error in region %s: %s", region, e)
        return []

def get_target_regions(session, explicit_regions):
    """Determines target regions to audit."""
    if explicit_regions:
        return explicit_regions
    
    try:
        ec2 = session.client('ec2')
        regions = [region['RegionName'] for region in ec2.describe_regions()['Regions']]
        return regions
    except (BotoCoreError, ClientError) as e:
        logging.error("Failed to automatically retrieve AWS regions: %s", e)
        # Fallback to a common default region if discovery fails
        return ['us-east-1']

def main():
    setup_logging()
    
    parser = argparse.ArgumentParser(
        description="Identify unattached AWS EBS volumes and calculate monthly financial waste."
    )
    parser.add_argument(
        '--regions',
        nargs='*',
        help="Space-separated list of AWS regions to audit. If omitted, all regions are scanned."
    )
    parser.add_argument(
        '--profile',
        help="AWS CLI profile name to use for authentication."
    )
    parser.add_argument(
        '--output',
        choices=['text', 'json'],
        default='text',
        help="Output format style (default: text)."
    )

    args = parser.parse_args()

    try:
        # Establish base session for region discovery if needed
        base_session_kwargs = {}
        if args.profile:
            base_session_kwargs['profile_name'] = args.profile
        base_session = boto3.Session(**base_session_kwargs)

        regions = get_target_regions(base_session, args.regions)
        logging.info("Target regions for audit: %s", ", ".join(regions))

        all_unattached_volumes = []
        for region in regions:
            volumes = audit_region_volumes(region, args.profile)
            all_unattached_volumes.extend(volumes)

        total_waste = sum(vol['EstimatedMonthlyCostUSD'] for vol in all_unattached_volumes)
        total_size = sum(vol['SizeGB'] for vol in all_unattached_volumes)

        audit_results = {
            'TotalUnattachedVolumes': len(all_unattached_volumes),
            'TotalSizeGB': total_size,
            'TotalEstimatedMonthlyWasteUSD': round(total_waste, 2),
            'Volumes': all_unattached_volumes
        }

        if args.output == 'json':
            print(json.dumps(audit_results, indent=2))
        else:
            print("\n" + "="*80)
            print("AWS UNATTACHED EBS VOLUMES AUDIT REPORT")
            print("="*80)
            print(f"Total Unattached Volumes: {len(all_unattached_volumes)}")
            print(f"Total Capacity:           {total_size} GB")
            print(f"Estimated Monthly Waste:  ${round(total_waste, 2):,.2f} USD")
            print("="*80)
            
            if all_unattached_volumes:
                print(f"{'Volume ID':<20} | {'Region':<12} | {'Type':<8} | {'Size (GB)':<10} | {'Monthly Cost':<12} | {'Name Tag'}")
                print("-" * 85)
                for vol in all_unattached_volumes:
                    print(
                        f"{vol['VolumeId']:<20} | "
                        f"{vol['Region']:<12} | "
                        f"{vol['VolumeType']:<8} | "
                        f"{vol['SizeGB']:<10} | "
                        f"${vol['EstimatedMonthlyCostUSD']:<11.2f} | "
                        f"{vol['Name']}"
                    )
            print("="*80 + "\n")

        sys.exit(0)

    except KeyboardInterrupt:
        logging.warning("Audit process interrupted by user.")
        sys.exit(130)
    except Exception as e:
        logging.critical("An unhandled critical error occurred: %s", e, exc_info=True)
        sys.exit(1)

if __name__ == '__main__':
    main()
