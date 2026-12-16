#!/usr/bin/env python3
"""
SSH Authorized Keys Auditor
============================
Purpose:
    Audits user home directories for SSH configurations, specifically inspecting
    ~/.ssh/authorized_keys files, detecting insecure file/directory permissions,
    and flagging unauthorized or unknown public keys against an optional
    trusted baseline.

Usage:
    python3 ssh_authorized_keys_auditor.py [--trusted-keys FILE] [--json] [--fix-perms]
"""

import argparse
import grp
import json
import logging
import os
import pwd
import sys
from datetime import datetime
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("ssh_auditor")


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Audit SSH authorized_keys and file permissions across user home directories."
    )
    parser.add_argument(
        "--trusted-keys",
        type=Path,
        default=None,
        help="Path to a file containing trusted public keys (one per line, or JSON array).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output the audit report in JSON format to stdout.",
    )
    parser.add_argument(
        "--fix-perms",
        action="store_true",
        help="Automatically correct insecure permissions on .ssh directories and authorized_keys files.",
    )
    parser.add_argument(
        "--min-uid",
        type=int,
        default=1000,
        help="Minimum UID to audit (default: 1000, excludes system accounts).",
    )
    parser.add_argument(
        "--max-uid",
        type=int,
        default=60000,
        help="Maximum UID to audit (default: 60000).",
    )
    return parser.parse_args()


def load_trusted_keys(path: Path) -> set:
    """Load trusted public keys from a file."""
    trusted = set()
    if not path or not path.is_file():
        return trusted

    try:
        content = path.read_text(encoding="utf-8").strip()
        if not content:
            return trusted

        # Check if JSON
        if content.startswith("["):
            data = json.loads(content)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, str):
                        # Normalize key by taking type and base64 parts
                        parts = item.strip().split()
                        if len(parts) >= 2:
                            trusted.add(f"{parts[0]} {parts[1]}")
        else:
            # Plain text, one per line
            for line in content.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split()
                    if len(parts) >= 2:
                        trusted.add(f"{parts[0]} {parts[1]}")
    except Exception as e:
        logger.error(f"Failed to load trusted keys from {path}: {e}")

    return trusted


def get_target_users(min_uid: int, max_uid: int) -> list:
    """Retrieve list of user entries within UID range who have valid home directories."""
    users = []
    for entry in pwd.getpwall():
        if min_uid <= entry.pw_uid <= max_uid:
            home_path = Path(entry.pw_dir)
            if home_path.is_dir():
                users.append(
                    {
                        "username": entry.pw_name,
                        "uid": entry.pw_uid,
                        "gid": entry.pw_gid,
                        "home": home_path,
                    }
                )
    return users


def check_permissions(path: Path, expected_type: str, max_octal: int, owner_uid: int) -> list:
    """Verify file or directory permissions and ownership."""
    issues = []
    try:
        stat_info = path.stat()
        mode = oct(stat_info.st_mode & 0o777)
        octal_val = int(mode, 8)

        # Check ownership
        if stat_info.st_uid != owner_uid:
            issues.append(
                f"Incorrect ownership on {path}: owned by UID {stat_info.st_uid}, expected UID {owner_uid}"
            )

        # Check permission bits (ensuring no unauthorized access bits are set)
        if octal_val > max_octal:
            issues.append(
                f"Insecure permissions on {path}: found {mode}, expected <= {oct(max_octal)}"
            )
    except FileNotFoundError:
        pass
    except Exception as e:
        issues.append(f"Error checking permissions for {path}: {e}")

    return issues


def fix_file_permissions(path: Path, owner_uid: int, owner_gid: int, is_dir: bool) -> bool:
    """Correct file or directory permissions and ownership."""
    try:
        os.chown(path, owner_uid, owner_gid)
        if is_dir:
            os.chmod(path, 0o700)
        else:
            os.chmod(path, 0o600)
        return True
    except Exception as e:
        logger.error(f"Failed to fix permissions for {path}: {e}")
        return False


def audit_user(user_info: dict, trusted_keys: set, fix: bool) -> dict:
    """Audit a single user's SSH configurations."""
    username = user_info["username"]
    uid = user_info["uid"]
    gid = user_info["gid"]
    home = user_info["home"]

    result = {
        "username": username,
        "uid": uid,
        "home": str(home),
        "ssh_dir_exists": False,
        "authorized_keys_exists": False,
        "permission_issues": [],
        "keys": [],
        "untrusted_keys": [],
        "fixed": False,
    }

    ssh_dir = home / ".ssh"
    auth_keys_file = ssh_dir / "authorized_keys"

    if not ssh_dir.is_dir():
        return result

    result["ssh_dir_exists"] = True

    # Audit .ssh directory permissions (expected max: 700)
    dir_issues = check_permissions(ssh_dir, "directory", 0o700, uid)
    if dir_issues:
        result["permission_issues"].extend(dir_issues)
        if fix:
            if fix_file_permissions(ssh_dir, uid, gid, is_dir=True):
                result["fixed"] = True

    if not auth_keys_file.is_file():
        return result

    result["authorized_keys_exists"] = True

    # Audit authorized_keys file permissions (expected max: 600)
    file_issues = check_permissions(auth_keys_file, "file", 0o600, uid)
    if file_issues:
        result["permission_issues"].extend(file_issues)
        if fix:
            if fix_file_permissions(auth_keys_file, uid, gid, is_dir=False):
                result["fixed"] = True

    # Parse and audit keys
    try:
        content = auth_keys_file.read_text(encoding="utf-8", errors="ignore")
        for line_num, line in enumerate(content.splitlines(), start=1):
            line_stripped = line.strip()
            if not line_stripped or line_stripped.startswith("#"):
                continue

            parts = line_stripped.split()
            if len(parts) >= 2:
                key_type = parts[0]
                key_body = parts[1]
                key_comment = " ".join(parts[2:]) if len(parts) > 2 else ""
                key_fingerprint = f"{key_type} {key_body}"

                key_info = {
                    "line": line_num,
                    "type": key_type,
                    "comment": key_comment,
                    "fingerprint_short": key_body[:20] + "...",
                }
                result["keys"].append(key_info)

                # Check against trusted keys if baseline is provided
                if trusted_keys:
                    if key_fingerprint not in trusted_keys:
                        result["untrusted_keys"].append(
                            {
                                "line": line_num,
                                "comment": key_comment,
                                "key": key_fingerprint,
                            }
                        )
    except Exception as e:
        logger.error(f"Error reading {auth_keys_file}: {e}")
        result["permission_issues"].append(f"Error reading file: {e}")

    return result


def main() -> int:
    """Main execution entry point."""
    args = parse_arguments()

    if os.geteuid() != 0:
        logger.warning("Script is not running as root. Some home directories or permission checks may fail.")

    trusted_keys = load_trusted_keys(args.trusted_keys) if args.trusted_keys else set()
    users = get_target_users(args.min_uid, args.max_uid)

    audit_report = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "total_users_checked": len(users),
        "audits": [],
        "compliance_failed": False,
    }

    failures_detected = 0

    for user in users:
        report = audit_user(user, trusted_keys, args.fix_perms)
        
        has_issues = bool(report["permission_issues"] or report["untrusted_keys"])
        if has_issues:
            failures_detected += 1

        audit_report["audits"].append(report)

    if failures_detected > 0:
        audit_report["compliance_failed"] = True

    if args.json:
        print(json.dumps(audit_report, indent=2))
    else:
        print("=== SSH Authorized Keys & Permissions Audit Report ===")
        print(f"Timestamp: {audit_report['timestamp']}")
        print(f"Users Audited: {audit_report['total_users_checked']}")
        print(f"Compliance Failures Found: {failures_detected}\n")

        for audit in audit_report["audits"]:
            if not audit["ssh_dir_exists"]:
                continue

            print(f"User: {audit['username']} (UID: {audit['uid']}, Home: {audit['home']})")
            
            if audit["permission_issues"]:
                print("  [!] Permission/Ownership Issues:")
                for issue in audit["permission_issues"]:
                    print(f"      - {issue}")
                if audit["fixed"]:
                    print("      -> Issues automatically remediated.")

            if audit["authorized_keys_exists"]:
                print(f"  [-] Authorized Keys Found: {len(audit['keys'])}")
                if args.trusted_keys and audit["untrusted_keys"]:
                    print("  [X] Untrusted/Unauthorized Keys Flagged:")
                    for uk in audit["untrusted_keys"]:
                        print(f"      - Line {uk['line']} ({uk['comment']})")
            print("-" * 50)

    # Exit with non-zero if compliance failed and we aren't just fixing them
    if failures_detected > 0 and not args.fix_perms:
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
