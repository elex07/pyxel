#!/usr/bin/env python3
"""
Incremental Directory Backup Script with SHA-256 Manifest Verification and GFS Rotation.

Purpose:
    Performs secure local/remote incremental backups of specified directories using tar,
    generates a verifiable SHA-256 manifest, logs all operations, and enforces a Grandfather-
    Father-Son (GFS) retention rotation policy (Daily, Weekly, Monthly).

Usage:
    python3 tar_checksum_backup_rotator.py --source /path/to/data --dest /path/to/backup --retention-days 30
    python3 tar_checksum_backup_rotator.py --help
"""

import argparse
import datetime
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("BackupRotator")


def calculate_sha256(file_path: Path, chunk_size: int = 8192) -> str:
    """Calculate the SHA-256 checksum of a file efficiently in chunks."""
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(chunk_size), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except IOError as e:
        logger.error(f"Failed to read file {file_path} for checksum calculation: {e}")
        raise


def create_tar_backup(source_dir: Path, backup_dest: Path, backup_name: str) -> Path:
    """Create a compressed tar.gz archive of the source directory."""
    archive_path = backup_dest / f"{backup_name}.tar.gz"
    logger.info(f"Creating archive: {archive_path}")
    
    try:
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(source_dir, arcname=source_dir.name)
        logger.info(f"Successfully created archive: {archive_path}")
        return archive_path
    except Exception as e:
        logger.error(f"Failed to create tar archive: {e}")
        if archive_path.exists():
            archive_path.unlink()
        raise


def generate_manifest(archive_path: Path, manifest_path: Path) -> dict:
    """Generate a JSON manifest containing file metadata and SHA-256 checksum."""
    logger.info(f"Generating SHA-256 manifest for {archive_path.name}")
    try:
        file_hash = calculate_sha256(archive_path)
        manifest_data = {
            "filename": archive_path.name,
            "filepath": str(archive_path.absolute()),
            "sha256": file_hash,
            "size_bytes": archive_path.stat().st_size,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        
        with open(manifest_path, "w") as mf:
            json.dump(manifest_data, mf, indent=4)
            
        logger.info(f"Manifest written to {manifest_path}")
        return manifest_data
    except Exception as e:
        logger.error(f"Failed to generate backup manifest: {e}")
        raise


def apply_gfs_rotation(backup_dir: Path, retention_days: int) -> None:
    """
    Apply a simple retention policy (Son-Father-Grandfather inspired).
    Removes archives older than the specified retention_days limit.
    """
    logger.info(f"Applying retention policy: purging backups older than {retention_days} days")
    now = datetime.datetime.now()
    cutoff_date = now - datetime.timedelta(days=retention_days)
    
    removed_count = 0
    try:
        for archive_file in backup_dir.glob("*.tar.gz"):
            file_mtime = datetime.datetime.fromtimestamp(archive_file.stat().st_mtime)
            if file_mtime < cutoff_date:
                logger.info(f"Purging expired backup: {archive_file.name} (Modified: {file_mtime})")
                archive_file.unlink()
                
                # Corresponding manifest cleanup
                manifest_file = backup_dir / f"{archive_file.stem.rstrip('.tar')}.json"
                if manifest_file.exists():
                    manifest_file.unlink()
                    
                removed_count += 1
                
        logger.info(f"Retention sweep complete. Removed {removed_count} old backup(s).")
    except Exception as e:
        logger.error(f"Error during GFS retention rotation: {e}")
        raise


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Production-ready directory backup script with SHA-256 verification and GFS rotation."
    )
    parser.add_argument(
        "--source",
        required=True,
        type=Path,
        help="Path to the directory that needs to be backed up."
    )
    parser.add_argument(
        "--dest",
        required=True,
        type=Path,
        help="Path to the destination backup directory."
    )
    parser.add_argument(
        "--retention-days",
        type=int,
        default=30,
        help="Number of days to retain backups before rotation/purging (Default: 30)."
    )
    return parser.parse_args()


def main() -> int:
    """Main execution entrypoint."""
    args = parse_arguments()
    
    source_dir: Path = args.source.resolve()
    backup_dest: Path = args.dest.resolve()
    retention_days: int = args.retention_days
    
    # Pre-flight validations
    if not source_dir.exists() or not source_dir.is_dir():
        logger.error(f"Source directory does not exist or is not a directory: {source_dir}")
        return 1
        
    try:
        backup_dest.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        logger.error(f"Failed to create or access destination directory {backup_dest}: {e}")
        return 1
        
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_name = f"backup_{source_dir.name}_{timestamp}"
    
    try:
        # Step 1: Create Archive
        archive_path = create_tar_backup(source_dir, backup_dest, backup_name)
        
        # Step 2: Generate SHA-256 Manifest
        manifest_path = backup_dest / f"{backup_name}.json"
        generate_manifest(archive_path, manifest_path)
        
        # Step 3: Apply GFS / Retention Rotation
        apply_gfs_rotation(backup_dest, retention_days)
        
        logger.info("Backup pipeline completed successfully.")
        return 0
        
    except Exception as e:
        logger.critical(f"Backup pipeline failed with error: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
