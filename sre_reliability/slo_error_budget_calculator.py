#!/usr/bin/env python3
"""
SRE Error Budget and Burn-Rate Calculator
-----------------------------------------
Purpose:
    Calculates Service Level Objective (SLO) error budgets, remaining budget,
    and multi-window burn rates based on availability targets and downtime.

Usage:
    python3 slo_error_budget_calculator.py --slo 99.9 --window-days 30 --downtime-minutes 45
    python3 slo_error_budget_calculator.py --slo 99.95 --window-days 7 --burn-rate 14.4 --json
"""

import argparse
import sys
import json
import logging
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("SRECalculator")


def calculate_error_budget(slo_target: float, window_days: int) -> dict:
    """Calculate total error budget metrics for a given SLO and window."""
    total_minutes = window_days * 24 * 60
    allowed_availability_ratio = slo_target / 100.0
    downtime_ratio = 1.0 - allowed_availability_ratio
    
    allowed_downtime_minutes = total_minutes * downtime_ratio
    allowed_downtime_seconds = allowed_downtime_minutes * 60
    
    return {
        "window_days": window_days,
        "total_window_minutes": total_minutes,
        "slo_target_percent": slo_target,
        "allowed_downtime_minutes": round(allowed_downtime_minutes, 2),
        "allowed_downtime_seconds": round(allowed_downtime_seconds, 2)
    }


def analyze_budget_consumption(budget_info: dict, actual_downtime_minutes: float) -> dict:
    """Analyze budget consumption given actual downtime."""
    total_allowed = budget_info["allowed_downtime_minutes"]
    
    if total_allowed == 0:
        consumed_percent = 100.0 if actual_downtime_minutes > 0 else 0.0
    else:
        consumed_percent = (actual_downtime_minutes / total_allowed) * 100.0
        
    remaining_minutes = max(0.0, total_allowed - actual_downtime_minutes)
    remaining_percent = max(0.0, 100.0 - consumed_percent)
    
    # Calculate burn rate over the window
    # Burn rate of 1.0 means exactly 100% of the error budget is consumed over the window.
    burn_rate = consumed_percent / 100.0 if total_allowed > 0 else 0.0

    return {
        "actual_downtime_minutes": round(actual_downtime_minutes, 2),
        "budget_consumed_percent": round(consumed_percent, 2),
        "budget_remaining_percent": round(remaining_percent, 2),
        "budget_remaining_minutes": round(remaining_minutes, 2),
        "current_burn_rate": round(burn_rate, 2)
    }


def calculate_burn_rate_alerts(slo_target: float, window_days: int) -> list:
    """
    Calculate standard Google SRE multi-window burn rate alerts.
    Standard alerts typically look at consuming X% of the budget in Y hours.
    """
    total_budget_minutes = (window_days * 24 * 60) * (1.0 - (slo_target / 100.0))
    if total_budget_minutes <= 0:
        return []

    # Standard SRE Alerting recommendations
    scenarios = [
        {"severity": "Page (Critical)", "budget_consumption_pct": 2.0, "time_window_hours": 1},
        {"severity": "Page (Critical)", "budget_consumption_pct": 5.0, "time_window_hours": 6},
        {"severity": "Ticket (Warning)", "budget_consumption_pct": 10.0, "time_window_hours": 24},
        {"severity": "Ticket (Warning)", "budget_consumption_pct": 20.0, "time_window_hours": 72},
    ]

    alerts = []
    for s in scenarios:
        # Burn rate = (% budget consumed) / (% time window is of total budget window)
        window_hours = s["time_window_hours"]
        window_days_fraction = window_hours / 24.0
        time_fraction = window_days_fraction / window_days
        
        if time_fraction > 0:
            burn_rate = (s["budget_consumption_pct"] / 100.0) / time_fraction
            downtime_allowed_in_window = total_budget_minutes * (s["budget_consumption_pct"] / 100.0)
            
            alerts.append({
                "severity": s["severity"],
                "time_window_hours": window_hours,
                "budget_consumption_target_pct": s["budget_consumption_pct"],
                "required_burn_rate": round(burn_rate, 2),
                "downtime_in_window_minutes": round(downtime_allowed_in_window, 2)
            })

    return alerts


def parse_arguments():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="SRE Error Budget and Burn-Rate Calculator",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument(
        "--slo",
        type=float,
        default=99.9,
        help="SLO availability target percentage (e.g., 99.9, 99.95, 99.99)"
    )
    parser.add_argument(
        "--window-days",
        type=int,
        default=30,
        help="Evaluation window size in days"
    )
    parser.add_argument(
        "--downtime-minutes",
        type=float,
        default=0.0,
        help="Actual or simulated downtime in minutes within the window"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format"
    )
    return parser.parse_args()


def main():
    """Main entry point for the script."""
    args = parse_arguments()

    if not (0.0 < args.slo <= 100.0):
        logger.error("SLO target must be greater than 0 and less than or equal to 100.")
        sys.exit(1)

    if args.window_days <= 0:
        logger.error("Window days must be a positive integer.")
        sys.exit(1)

    if args.downtime_minutes < 0:
        logger.error("Downtime minutes cannot be negative.")
        sys.exit(1)

    try:
        # Core Calculations
        budget_summary = calculate_error_budget(args.slo, args.window_days)
        consumption_summary = analyze_budget_consumption(budget_summary, args.downtime_minutes)
        burn_rate_alerts = calculate_burn_rate_alerts(args.slo, args.window_days)

        output_data = {
            **budget_summary,
            **consumption_summary,
            "recommended_alerts": burn_rate_alerts
        }

        if args.json:
            print(json.dumps(output_data, indent=4))
        else:
            print("\n" + "=" * 60)
            print(" SRE ERROR BUDGET & BURN-RATE ANALYSIS")
            print("=" * 60)
            print(f" SLO Target            : {output_data['slo_target_percent']}%")
            print(f" Evaluation Window     : {output_data['window_days']} days ({output_data['total_window_minutes']} mins)")
            print(f" Allowed Downtime      : {output_data['allowed_downtime_minutes']} minutes ({output_data['allowed_downtime_seconds']} seconds)")
            print("-" * 60)
            print(f" Actual Downtime       : {output_data['actual_downtime_minutes']} minutes")
            print(f" Budget Consumed       : {output_data['budget_consumed_percent']}%")
            print(f" Budget Remaining      : {output_data['budget_remaining_percent']}% ({output_data['budget_remaining_minutes']} mins)")
            print(f" Current Burn Rate     : {output_data['current_burn_rate']}x")
            print("-" * 60)
            print(" Multi-Window Burn Rate Alert Thresholds:")
            for alert in output_data['recommended_alerts']:
                print(f"  * [{alert['severity']}] Consumes {alert['budget_consumption_target_pct']}% budget "
                      f"in {alert['time_window_hours']}h -> Burn Rate: {alert['required_burn_rate']}x "
                      f"(Downtime: {alert['downtime_in_window_minutes']}m)")
            print("=" * 60 + "\n")

        sys.exit(0)

    except Exception as e:
        logger.exception(f"An unexpected error occurred: {e}")
        sys.exit(2)


if __name__ == "__main__":
    main()
