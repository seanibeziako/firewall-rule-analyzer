#!/usr/bin/env python3
"""
Firewall Rule Analyzer - Main Entry Point

Parses firewall configurations and rulesets to detect security issues
including overly permissive rules, shadow rules, redundant rules,
and policy conflicts.
"""

import argparse
import sys
import os

from rule_parser import RuleParser
from analysis_engine import AnalysisEngine
from report_generator import ReportGenerator


def main():
    """Main entry point for the Firewall Rule Analyzer."""
    parser = argparse.ArgumentParser(
        description="Firewall Rule Analyzer - Detect security issues in firewall configurations",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python firewall_analyzer.py -f iptables -i sample_configs/iptables_rules.txt
  python firewall_analyzer.py -f csv -i sample_configs/firewall_rules.csv --output-format json
  python firewall_analyzer.py -f json -i sample_configs/firewall_rules.json -o report.txt
        """
    )

    parser.add_argument(
        "-f", "--format",
        choices=["iptables", "csv", "json"],
        required=True,
        help="Format of the firewall configuration file"
    )
    parser.add_argument(
        "-i", "--input",
        required=True,
        help="Path to the firewall configuration file"
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Path to save the report (default: stdout)"
    )
    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output report format (default: text)"
    )
    parser.add_argument(
        "--severity",
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="Minimum severity level to report (default: low)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )

    args = parser.parse_args()

    # Validate input file exists
    if not os.path.isfile(args.input):
        print(f"Error: Input file not found: {args.input}")
        sys.exit(1)

    # Parse firewall rules
    if args.verbose:
        print(f"[*] Parsing {args.format} rules from: {args.input}")

    rule_parser = RuleParser()
    try:
        rules = rule_parser.parse(args.input, args.format)
    except Exception as e:
        print(f"Error parsing rules: {e}")
        sys.exit(1)

    if args.verbose:
        print(f"[*] Parsed {len(rules)} rules successfully")

    # Run analysis
    if args.verbose:
        print("[*] Running security analysis...")

    engine = AnalysisEngine()
    findings = engine.analyze(rules)

    # Filter by severity
    severity_levels = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    min_severity = severity_levels.get(args.severity, 0)
    filtered_findings = [
        f for f in findings
        if severity_levels.get(f.get("severity", "low"), 0) >= min_severity
    ]

    if args.verbose:
        print(f"[*] Found {len(filtered_findings)} findings at severity >= {args.severity}")

    # Generate report
    reporter = ReportGenerator()
    if args.output_format == "json":
        report = reporter.generate_json(rules, filtered_findings)
    else:
        report = reporter.generate_text(rules, filtered_findings)

    # Output report
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[+] Report saved to: {args.output}")
    else:
        print(report)

    # Return exit code based on critical/high findings
    critical_count = sum(1 for f in filtered_findings if f.get("severity") == "critical")
    high_count = sum(1 for f in filtered_findings if f.get("severity") == "high")

    if critical_count > 0:
        sys.exit(2)
    elif high_count > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
