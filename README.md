# DevOps, SRE & Linux SysAdmin Python Automation

A collection of production-ready Python 3 automation scripts and operational utilities built for DevOps engineers, Site Reliability Engineers (SREs), and Linux Systems Administrators.

## Repository Description (for GitHub Settings)

> Production-ready Python 3 automation scripts for DevOps, SRE, and Linux SysAdmin workflows—covering system diagnostics, networking, AWS cloud auditing, container troubleshooting, and CI/CD utilities.

---

## Overview

Each script in this repository is designed as a standalone, CLI-driven operational tool featuring `argparse` flags, structured logging, error handling, timeouts, and standard exit codes (`0` for success, non-zero on failure).

## Directory Structure

```text
.
├── aws_ops/             # AWS resource auditing, cost optimization, and security checks (boto3)
├── backup_recovery/     # Incremental backup, checksum verification, and retention utilities
├── cicd_automation/     # Git hygiene, secret leak scanning, and deployment config validation
├── containers_k8s/      # Kubernetes pod diagnostics and Docker resource cleanup tools
├── linux_diagnostics/   # Disk/inode monitoring, systemd health checks, /proc & OOM log analysis
├── networking/          # TLS certificate expiry checks, TCP latency probes, DNS & Nginx log analysis
├── sre_reliability/     # Alertmanager silence automation and SLO error budget calculators
├── scripts/             # Automation helpers for task generation and queue management
├── list.txt             # Automated task queue
└── script.sh            # Execution wrapper for daily task processing
```

## Categories Covered

- **Linux Diagnostics:** Filesystem and inode threshold watchdogs, zombie/high-RSS process inspection via `/proc`, `systemd` unit auditing, and kernel OOM killer log summarization.
- **Networking & Edge:** TLS/SSL certificate expiration scanners, TCP port reachability probes, cross-resolver DNS verification, and Nginx access log analyzers.
- **AWS Operations:** Unattached EBS volume cost audits, stale IAM access key reporting, S3 public access/encryption checks, and ECS deployment stabilization watchers.
- **Containers & Kubernetes:** `CrashLoopBackOff` pod log/event collectors and dry-run-first Docker resource pruners.
- **CI/CD & Security:** Stale Git branch cleanup, pre-commit secret/entropy scanning, and YAML environment config validation.
- **SRE & Backup:** Prometheus Alertmanager maintenance window silences, SLO burn-rate calculators, and SHA-256 verified backup rotation.

## Prerequisites

- **Python:** 3.10 or higher
- **Optional Libraries** (depending on the script):
  ```bash
  pip install boto3 requests psutil pyyaml
  ```

## Usage

Every script supports `--help` to inspect available CLI flags and defaults:

```bash
python3 linux_diagnostics/disk_inode_watchdog.py --help
python3 networking/ssl_cert_expiry_checker.py --help
```

## License

This repository is intended for operational reference, automation, and infrastructure learning.