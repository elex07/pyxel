#!/usr/bin/env python3
"""
AWS ECS Service Deployment Waiter

Purpose:
    Polls an Amazon ECS service deployment until it reaches a steady state
    or fails. If tasks fail during the deployment or fail to start, it fetches
    and prints the stopped task failure reasons to aid in fast debugging.

Usage:
    python3 aws_ops/ecs_service_deployment_waiter.py --cluster my-cluster --service my-service
"""

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
import boto3
from botocore.exceptions import BotoCoreError, ClientError

# Configure structured-friendly logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("ecs_deployment_waiter")


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Poll an ECS service deployment stability and print stopped task failure reasons."
    )
    parser.add_argument(
        "--cluster",
        required=True,
        help="Name or full ARN of the ECS cluster."
    )
    parser.add_argument(
        "--service",
        required=True,
        help="Name or full ARN of the ECS service."
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=1200,
        help="Maximum time to wait in seconds (default: 1200 seconds / 20 minutes)."
    )
    parser.add_argument(
        "--poll-interval",
        type=int,
        default=15,
        help="Polling interval in seconds (default: 15 seconds)."
    )
    parser.add_argument(
        "--region",
        default=None,
        help="AWS region (defaults to default boto3 configuration/environment)."
    )
    return parser.parse_args()


def get_ecs_client(region: str = None):
    """Initialize and return a boto3 ECS client."""
    try:
        return boto3.client("ecs", region_name=region)
    except (BotoCoreError, ClientError) as e:
        logger.critical("Failed to initialize AWS ECS client: %s", e)
        sys.exit(2)


def fetch_stopped_tasks_reasons(ecs_client, cluster: str, service: str, deployment_id: str) -> None:
    """Fetch recently stopped tasks for the service and log their failure reasons."""
    logger.info("Fetching stopped tasks for cluster '%s', service '%s'...", cluster, service)
    try:
        # List tasks with STOPPED status
        response = ecs_client.list_tasks(
            cluster=cluster,
            serviceName=service,
            desiredStatus="STOPPED",
            maxResults=10
        )
        task_arns = response.get("taskArns", [])
        
        if not task_arns:
            logger.info("No stopped tasks found associated with this service.")
            return

        # Describe the stopped tasks to extract failure reasons and container codes
        tasks_desc = ecs_client.describe_tasks(
            cluster=cluster,
            tasks=task_arns
        )

        logger.error("=" * 60)
        logger.error("STOPPED TASK FAILURE DIAGNOSTICS (Deployment: %s):", deployment_id)
        logger.error("=" * 60)

        for task in tasks_desc.get("tasks", []):
            task_id = task["taskArn"].split("/")[-1]
            stopped_reason = task.get("stoppedReason", "No stoppedReason provided")
            stop_code = task.get("stopCode", "UNKNOWN")
            created_at = task.get("createdAt", "N/A")
            stopped_at = task.get("stoppedAt", "N/A")

            logger.error("Task ID:       %s", task_id)
            logger.error("Stop Code:     %s", stop_code)
            logger.error("Stopped Reason:%s", stopped_reason)
            logger.error("Created At:    %s", created_at)
            logger.error("Stopped At:    %s", stopped_at)

            # Inspect individual containers for exit codes and failure messages
            for container in task.get("containers", []):
                c_name = container.get("name", "unknown")
                c_exit = container.get("exitCode", "N/A")
                c_reason = container.get("reason", "N/A")
                logger.error("  -> Container:  %s", c_name)
                logger.error("     Exit Code:  %s", c_exit)
                logger.error("     Reason:     %s", c_reason)

            logger.error("-" * 60)

    except (BotoCoreError, ClientError) as e:
        logger.error("Failed to retrieve stopped tasks diagnostic information: %s", e)


def monitor_deployment(cluster: str, service: str, timeout: int, poll_interval: int, region: str) -> int:
    """
    Polls the ECS service deployment status until it succeeds, fails, or times out.
    Returns 0 on success, 1 on deployment failure, 2 on operational/API error.
    """
    ecs_client = get_ecs_client(region)
    start_time = datetime.now(timezone.utc).timestamp()
    target_deployment_id = None

    logger.info("Starting deployment watcher for service '%s' in cluster '%s'", service, cluster)

    # Initial check to capture the active deployment ID we care about
    try:
        response = ecs_client.describe_services(cluster=cluster, services=[service])
        services = response.get("services", [])
        if not services:
            logger.error("Service '%s' not found in cluster '%s'.", service, cluster)
            return 2
        
        deployments = services[0].get("deployments", [])
        if not deployments:
            logger.error("No deployments found for service '%s'.", service)
            return 2
        
        # The primary deployment is usually the first one in the list
        target_deployment_id = deployments[0]["id"]
        logger.info("Target deployment ID locked: %s", target_deployment_id)

    except (BotoCoreError, ClientError) as e:
        logger.error("AWS API error during initial service description: %s", e)
        return 2

    while True:
        elapsed_time = datetime.now(timezone.utc).timestamp() - start_time
        if elapsed_time > timeout:
            logger.error("Timeout reached (%d seconds) waiting for deployment to stabilize.", timeout)
            fetch_stopped_tasks_reasons(ecs_client, cluster, service, target_deployment_id)
            return 1

        try:
            response = ecs_client.describe_services(cluster=cluster, services=[service])
            services = response.get("services", [])
            if not services:
                logger.error("Service '%s' vanished during deployment monitoring.", service)
                return 2

            service_data = services[0]
            deployments = service_data.get("deployments", [])
            
            # Find our target deployment status
            current_deployment = None
            for dep in deployments:
                if dep["id"] == target_deployment_id:
                    current_deployment = dep
                    break

            if not current_deployment:
                logger.warning("Target deployment %s is no longer present in service deployments.", target_deployment_id)
                # Check if service is fully steady state now
                if service_data.get("status") == "ACTIVE" and len(deployments) == 1 and deployments[0].get("status") == "PRIMARY" and deployments[0].get("runningCount") == deployments[0].get("desiredCount"):
                    logger.info("Service reached steady state successfully.")
                    return 0
                return 1

            dep_status = current_deployment.get("status")
            rollout_state = current_deployment.get("rolloutState", "IN_PROGRESS")
            running_count = current_deployment.get("runningCount", 0)
            desired_count = current_deployment.get("desiredCount", 0)
            pending_count = current_deployment.get("pendingCount", 0)

            logger.info(
                "Deployment Status: %s | Rollout State: %s | Desired: %d | Running: %d | Pending: %d | Elapsed: %ds",
                dep_status, rollout_state, desired_count, running_count, pending_count, int(elapsed_time)
            )

            if rollout_state == "COMPLETED":
                logger.info("Deployment successfully completed!")
                return 0

            if rollout_state == "FAILED":
                logger.error("Deployment failed according to ECS rollout state.")
                fetch_stopped_tasks_reasons(ecs_client, cluster, service, target_deployment_id)
                return 1

            # Fallback check for service events indicating failure (e.g., circuit breaker or unable to place tasks)
            events = service_data.get("events", [])
            if events:
                latest_event = events[0].get("message", "")
                if "was unable to place a task" in latest_event or "service was unable to rollout" in latest_event:
                    logger.error("Detected critical failure event: %s", latest_event)

        except (BotoCoreError, ClientError) as e:
            logger.warning("Transient AWS API error encountered: %s. Retrying...", e)

        time.sleep(poll_interval)


def main():
    """Main execution entry point."""
    args = parse_arguments()
    exit_code = monitor_deployment(
        cluster=args.cluster,
        service=args.service,
        timeout=args.timeout,
        poll_interval=args.poll_interval,
        region=args.region
    )
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
