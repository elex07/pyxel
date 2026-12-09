#!/usr/bin/env python3
"""
Module: git_stale_branch_cleaner.py
Purpose: DevOps utility to identify and optionally delete merged or stale Git branches
         older than a specified threshold (default: 60 days).
Usage:
    python3 git_stale_branch_cleaner.py --repo-path /path/to/repo --days 60 --dry-run
"""

import argparse
from datetime import datetime, timezone
import logging
from pathlib import Path
import subprocess
import sys

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("git_stale_cleaner")


def run_git_command(cmd: list[str], cwd: Path) -> str:
    """Execute a git subcommand securely and return stdout."""
    try:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
            timeout=30,
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        logger.error(
            f"Git command failed: '({' '.join(cmd)})'. Error: {e.stderr.strip()}"
        )
        raise
    except subprocess.TimeoutExpired:
        logger.error(f"Git command timed out: '({' '.join(cmd)})'")
        raise


def is_git_repository(path: Path) -> bool:
    """Check if the target path is a valid git repository."""
    if not path.exists() or not path.is_dir():
        return False
    git_dir = path / ".git"
    return git_dir.exists()


def get_branch_last_commit_date(branch: str, cwd: Path) -> datetime:
    """Get the datetime of the last commit on a specific branch."""
    # Using committerdate instead of author date to track actual activity
    date_str = run_git_command(
        ["git", "log", "-1", "--format=%ct", branch], cwd=cwd
    )
    timestamp = int(date_str)
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def get_merged_branches(base_branch: str, cwd: Path) -> set[str]:
    """Retrieve a set of branches fully merged into the base branch."""
    output = run_git_command(["git", "branch", "--merged", base_branch], cwd=cwd)
    branches = set()
    for line in output.splitlines():
        cleaned = line.strip().replace("*", "").strip()
        if cleaned:
            branches.add(cleaned)
    return branches


def get_local_branches(cwd: Path) -> list[str]:
    """Retrieve all local branches."""
    output = run_git_command(["git", "branch", "--format=%(refname:short)"], cwd=cwd)
    return [b.strip() for b in output.splitlines() if b.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="List and optionally delete merged or stale Git branches older than N days."
    )
    parser.add_argument(
        "--repo-path",
        type=Path,
        default=Path.cwd(),
        help="Path to the local Git repository (default: current working directory)",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=60,
        help="Age threshold in days for stale branches (default: 60)",
    )
    parser.add_argument(
        "--base-branch",
        type=str,
        default="main",
        help="Base branch to check merge status against (default: main)",
    )
    parser.add_argument(
        "--exclude",
        nargs="*",
        default=["main", "master", "develop", "stage", "production"],
        help="Branch names to protect from deletion/listing",
    )
    parser.add_argument(
        "--delete",
        action="store_true",
        help="Actually delete identified stale/merged branches (default: dry-run only)",
    )
    parser.add_argument(
        "--force-delete",
        action="store_true",
        help="Force delete branches (-D instead of -d)",
    )

    args = parser.parse_args()
    repo_path = args.repo_path.resolve()

    logger.info(f"Target repository: {repo_path}")
    if not is_git_repository(repo_path):
        logger.critical(f"Path '{repo_path}' is not a valid Git repository.")
        return 2

    try:
        # Ensure remote tracking is fresh locally if possible (non-blocking if offline)
        logger.info("Running git fetch --prune...")
        try:
            run_git_command(["git", "fetch", "--prune"], cwd=repo_path)
        except Exception:
            logger.warning(
                "Git fetch failed or offline; proceeding with local cache state."
            )

        local_branches = get_local_branches(repo_path)
        merged_branches = get_merged_branches(args.base_branch, repo_path)
        protected_branches = set(args.exclude)

        now = datetime.now(timezone.utc)
        threshold_delta = args.days

        stale_candidates = []

        logger.info(
            f"Analyzing branches against base '{args.base_branch}' (Threshold: {threshold_delta} days)..."
        )

        for branch in local_branches:
            if branch in protected_branches:
                continue

            try:
                last_commit_dt = get_branch_last_commit_date(branch, repo_path)
                age_days = (now - last_commit_dt).days
                is_merged = branch in merged_branches

                if age_days >= threshold_delta or is_merged:
                    stale_candidates.append(
                        {
                            "branch": branch,
                            "age_days": age_days,
                            "is_merged": is_merged,
                            "last_commit": last_commit_dt.isoformat(),
                        }
                    )
            except Exception as err:
                logger.warning(f"Could not process branch '{branch}': {err}")

        if not stale_candidates:
            logger.info("No stale or merged branches found matching criteria.")
            return 0

        print("\n" + "=" * 80)
        print(f"{'BRANCH':<35} | {'AGE (DAYS)':<10} | {'MERGED?':<8} | {'LAST COMMIT'}")
        print("-" * 80)
        for item in stale_candidates:
            print(
                f"{item['branch']:<35} | {item['age_days']:<10} | {str(item['is_merged']):<8} | {item['last_commit']}"
            )
        print("=" * 80 + "\n")

        if args.delete:
            delete_flag = "-D" if args.force_delete else "-d"
            logger.info(
                f"Executing branch deletion using flag '{delete_flag}'..."
            )
            for item in stale_candidates:
                branch = item["branch"]
                try:
                    logger.info(f"Deleting branch: {branch}")
                    run_git_command(
                        ["git", "branch", delete_flag, branch], cwd=repo_path
                    )
                except Exception as err:
                    logger.error(f"Failed to delete branch '{branch}': {err}")
        else:
            logger.info(
                "Dry-run mode active. Pass '--delete' to remove these branches automatically."
            )

        return 0

    except Exception as e:
        logger.critical(f"An unexpected error occurred: {e}", exc_info=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
