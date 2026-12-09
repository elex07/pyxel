#!/usr/bin/env python3
"""
Kubernetes Pod Diagnostics Collector for CrashLoopBackOff Pods.

This script identifies pods in a 'CrashLoopBackOff' or failing state across
a Kubernetes cluster (or a specific namespace), collects their descriptions,
previous and current logs, and related events, and archives them into a
timestamped directory for post-mortem analysis.

Usage:
    python3 k8s_crashloop_pod_collector.py --namespace default --output-dir ./diagnostics
    python3 k8s_crashloop_pod_collector.py --all-namespaces --kubeconfig /path/to/config
"""

import argparse
from datetime import datetime
import json
import logging
from pathlib import Path
import shutil
import subprocess
import sys

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("k8s_diagnostics")


def check_dependencies() -> None:
    """Verify that kubectl is installed and accessible in the system PATH."""
    if not shutil.which("kubectl"):
        logger.error(
            "Required dependency 'kubectl' not found in PATH. Please install it."
        )
        sys.exit(1)


def run_kubectl(cmd_args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    """Execute a kubectl command with a timeout and return exit code, stdout, stderr."""
    full_cmd = ["kubectl"] + cmd_args
    logger.debug(f"Executing command: {' '.join(full_cmd)}")
    try:
        result = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        logger.error(f"Command timed out after {timeout} seconds: {' '.join(full_cmd)}")
        return 124, "", "Command timed out"
    except Exception as e:
        logger.error(f"Failed to execute {' '.join(full_cmd)}: {e}")
        return 1, "", str(e)


def get_failing_pods(namespace: str, all_namespaces: bool) -> list[dict]:
    """Retrieve pods in CrashLoopBackOff, Error, or container status failure states."""
    cmd = ["get", "pods", "-o", "json"]
    if all_namespaces:
        cmd.append("--all-namespaces")
    elif namespace:
        cmd.extend(["-n", namespace])

    code, stdout, stderr = run_kubectl(cmd)
    if code != 0:
        logger.error(f"Failed to list pods: {stderr.strip()}")
        sys.exit(1)

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse kubectl output as JSON: {e}")
        sys.exit(1)

    failing_pods = []
    items = data.get("items", [])

    for pod in items:
        metadata = pod.get("metadata", {})
        pod_name = metadata.get("name")
        pod_ns = metadata.get("namespace")
        status = pod.get("status", {})
        phase = status.get("phase")

        # Check for container statuses indicating failure
        is_failing = False
        reasons_to_catch = {
            "CrashLoopBackOff",
            "Error",
            "OOMKilled",
            "CreateContainerConfigError",
            "ImagePullBackOff",
            "ErrImagePull",
        }

        # Check init container statuses
        for container_status in status.get("initContainerStatuses", []):
            state = container_status.get("state", {})
            waiting_reason = state.get("waiting", {}).get("reason", "")
            terminated_reason = state.get("terminated", {}).get("reason", "")
            if (
                waiting_reason in reasons_to_catch
                or terminated_reason in reasons_to_catch
            ):
                is_failing = True
                break

        # Check regular container statuses
        if not is_failing:
            for container_status in status.get("containerStatuses", []):
                state = container_status.get("state", {})
                waiting_reason = state.get("waiting", {}).get("reason", "")
                terminated_reason = state.get("terminated", {}).get("reason", "")
                if (
                    waiting_reason in reasons_to_catch
                    or terminated_reason in reasons_to_catch
                ):
                    is_failing = True
                    break

        # Also flag if phase is Failed or Unknown
        if phase in ["Failed", "Unknown"]:
            is_failing = True

        if is_failing:
            failing_pods.append(
                {
                    "name": pod_name,
                    "namespace": pod_ns,
                    "phase": phase,
                }
            )

    return failing_pods


def collect_pod_diagnostics(pod_name: str, namespace: str, output_dir: Path) -> None:
    """Collect describe output, current logs, previous logs, and container specs for a pod."""
    pod_dir = output_dir / namespace / pod_name
    pod_dir.mkdir(parents=True, exist_ok=True)
    logger.info(f"Collecting diagnostics for pod: {namespace}/{pod_name}")

    # 1. Collect 'kubectl describe pod'
    code, stdout, stderr = run_kubectl(["describe", "pod", pod_name, "-n", namespace])
    if code == 0:
        (pod_dir / "describe.txt").write_text(stdout, encoding="utf-8")
    else:
        (pod_dir / "describe.err").write_text(stderr, encoding="utf-8")

    # 2. Get pod JSON to extract container names
    code, stdout, _ = run_kubectl(["get", "pod", pod_name, "-n", namespace, "-o", "json"])
    containers = []
    if code == 0:
        (pod_dir / "pod.json").write_text(stdout, encoding="utf-8")
        try:
            pod_json = json.loads(stdout)
            spec = pod_json.get("spec", {})
            for c in spec.get("containers", []):
                containers.append(c.get("name"))
            for c in spec.get("initContainers", []):
                containers.append(c.get("name"))
        except json.JSONDecodeError:
            pass

    # 3. Collect logs for each container (current and previous)
    logs_dir = pod_dir / "logs"
    logs_dir.mkdir(exist_ok=True)

    for container in containers:
        # Current logs
        code, stdout, stderr = run_kubectl(
            ["logs", pod_name, "-n", namespace, "-c", container, "--tail=500"]
        )
        if code == 0:
            (logs_dir / f"{container}.log").write_text(stdout, encoding="utf-8")
        else:
            (logs_dir / f"{container}.log.err").write_text(stderr, encoding="utf-8")

        # Previous logs (critical for CrashLoopBackOff)
        code, stdout, stderr = run_kubectl(
            [
                "logs",
                pod_name,
                "-n",
                namespace,
                "-c",
                container,
                "--previous",
                "--tail=500",
            ]
        )
        if code == 0:
            (logs_dir / f"{container}-previous.log").write_text(
                stdout, encoding="utf-8"
            )
        else:
            (logs_dir / f"{container}-previous.log.err").write_text(
                stderr, encoding="utf-8"
            )

    # 4. Collect namespace events related to this pod
    code, stdout, stderr = run_kubectl(
        [
            "get",
            "events",
            "-n",
            namespace,
            "--field-selector",
            f"involvedObject.name={pod_name}",
            "-o",
            "json",
        ]
    )
    if code == 0:
        (pod_dir / "events.json").write_text(stdout, encoding="utf-8")
    else:
        (pod_dir / "events.err").write_text(stderr, encoding="utf-8")


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Collect diagnostics (describe, logs, previous logs, events) for failing Kubernetes pods."
    )
    parser.add_argument(
        "-n",
        "--namespace",
        default="default",
        help="Kubernetes namespace to scan (default: default)",
    )
    parser.add_argument(
        "-A",
        "--all-namespaces",
        action="store_true",
        help="Scan all namespaces in the cluster",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default="./k8s_diagnostics_output",
        help="Directory where diagnostic bundles will be saved",
    )
    parser.add_argument(
        "--kubeconfig",
        default=None,
        help="Path to explicit kubeconfig file to use",
    )
    parser.add_argument(
        "--context",
        default=None,
        help="Kubeconfig context to use",
    )
    return parser.parse_args()


def main() -> None:
    """Main execution flow."""
    args = parse_args()
    check_dependencies()

    # Set up environment or flags if custom kubeconfig or context provided
    if args.kubeconfig:
        import os

        os.environ["KUBECONFIG"] = args.kubeconfig
        logger.info(f"Using explicit kubeconfig: {args.kubeconfig}")

    if args.context:
        # Pre-flight check / set context if requested
        code, _, stderr = run_kubectl(["config", "use-context", args.context])
        if code != 0:
            logger.error(
                f"Failed to set context to '{args.context}': {stderr.strip()}"
            )
            sys.exit(1)
        logger.info(f"Using Kubernetes context: {args.context}")

    # Prepare output path
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    base_output_dir = Path(args.output_dir) / f"diagnostic_run_{timestamp}"
    base_output_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Scanning cluster for failing/CrashLoopBackOff pods...")
    failing_pods = get_failing_pods(
        namespace=args.namespace, all_namespaces=args.all_namespaces
    )

    if not failing_pods:
        logger.info("No failing or CrashLoopBackOff pods found.")
        sys.exit(0)

    logger.info(f"Found {len(failing_pods)} failing pod(s). Starting collection...")

    for pod in failing_pods:
        collect_pod_diagnostics(
            pod_name=pod["name"],
            namespace=pod["namespace"],
            output_dir=base_output_dir,
        )

    logger.info(
        f"Diagnostic collection completed successfully. Bundle located at: {base_output_dir.resolve()}"
    )
    sys.exit(0)


if __name__ == "__main__":
    main()
