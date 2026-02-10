'''
Report Generator

Produces formatted security assessment reports from analysis findings.
Supports both human-readable text output and structured JSON output
for integration with other tools.
'''

import json
from datetime import datetime
from typing import List, Dict, Any
from firewall_rule import FirewallRule


class ReportGenerator:
    '''Generates security assessment reports from firewall analysis findings.'''

    def generate_text(self, rules: List[FirewallRule], findings: List[Dict]) -> str:
        '''
        Generate a human-readable text report.

        Args:
            rules: List of analyzed FirewallRule objects.
            findings: List of finding dictionaries from AnalysisEngine.

        Returns:
            Formatted text report as a string.
        '''
        lines = []
        sep = "=" * 72

        # Header
        lines.append(sep)
        lines.append("FIREWALL RULE ANALYSIS REPORT")
        lines.append(sep)
        lines.append(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Total rules analyzed: {len(rules)}")
        lines.append(f"Total findings: {len(findings)}")
        lines.append("")

        # Summary statistics
        lines.append("-" * 40)
        lines.append("SEVERITY SUMMARY")
        lines.append("-" * 40)

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            sev = f.get("severity", "low")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        for sev in ["critical", "high", "medium", "low"]:
            count = severity_counts[sev]
            label = sev.upper().ljust(10)
            bar = "#" * count
            lines.append(f"  {label}: {count:3d}  {bar}")

        # Risk score summary
        if findings:
            scores = [f.get("risk_score", 0) for f in findings]
            avg_score = sum(scores) / len(scores)
            max_score = max(scores)
            lines.append("")
            lines.append(f"  Average risk score: {avg_score:.1f}/100")
            lines.append(f"  Highest risk score: {max_score}/100")

            if avg_score >= 70:
                overall = "CRITICAL - Immediate remediation required"
            elif avg_score >= 50:
                overall = "HIGH - Significant issues require attention"
            elif avg_score >= 30:
                overall = "MEDIUM - Several items should be addressed"
            else:
                overall = "LOW - Minor improvements recommended"
            lines.append(f"  Overall assessment: {overall}")

        lines.append("")

        # Detailed findings
        lines.append(sep)
        lines.append("DETAILED FINDINGS")
        lines.append(sep)
        lines.append("")

        if not findings:
            lines.append("  No security issues detected. Configuration appears sound.")
            lines.append("")
        else:
            for f in findings:
                fid = f.get("finding_id", "N/A")
                title = f.get("title", "Unknown")
                lines.append(f"[{fid}] {title}")
                lines.append(f"  Severity:       {f.get('severity', 'N/A').upper()}")
                lines.append(f"  Risk Score:     {f.get('risk_score', 0)}/100")
                if f.get("rule_number", 0) > 0:
                    lines.append(f"  Affected Rule:  {f.get('rule_number')}")
                if f.get("rule_text"):
                    lines.append(f"  Rule Details:   {f.get('rule_text')}")
                lines.append(f"  Description:    {f.get('description', 'N/A')}")
                lines.append(f"  Recommendation: {f.get('recommendation', 'N/A')}")
                lines.append("")

        # Rules summary table
        lines.append(sep)
        lines.append("RULES SUMMARY")
        lines.append(sep)
        lines.append("")

        header = (
            f"  {'#':<5} {'Chain':<10} {'Action':<8} {'Proto':<6} "
            f"{'Source':<18} {'Destination':<18} {'DPort':<8} {'Enabled'}"
        )
        lines.append(header)
        lines.append("  " + "-" * 95)

        for rule in rules:
            src = rule.source[:16] if len(rule.source) > 16 else rule.source
            dst = rule.destination[:16] if len(rule.destination) > 16 else rule.destination
            enabled = "Yes" if rule.enabled else "No"
            lines.append(
                f"  {rule.rule_number:<5} {rule.chain:<10} {rule.action:<8} "
                f"{rule.protocol:<6} {src:<18} {dst:<18} "
                f"{rule.destination_port:<8} {enabled}"
            )

        lines.append("")
        lines.append(sep)
        lines.append("END OF REPORT")
        lines.append(sep)

        return chr(10).join(lines)

    def generate_json(self, rules: List[FirewallRule], findings: List[Dict]) -> str:
        '''
        Generate a structured JSON report.

        Args:
            rules: List of analyzed FirewallRule objects.
            findings: List of finding dictionaries from AnalysisEngine.

        Returns:
            JSON-formatted report as a string.
        '''
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            sev = f.get("severity", "low")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        scores = [f.get("risk_score", 0) for f in findings] if findings else [0]

        report = {
            "report_metadata": {
                "title": "Firewall Rule Analysis Report",
                "generated_at": datetime.now().isoformat(),
                "tool": "Firewall Rule Analyzer",
                "version": "1.0.0",
            },
            "summary": {
                "total_rules": len(rules),
                "total_findings": len(findings),
                "severity_breakdown": severity_counts,
                "average_risk_score": round(sum(scores) / len(scores), 1),
                "highest_risk_score": max(scores),
            },
            "findings": findings,
            "rules": [
                {
                    "rule_number": r.rule_number,
                    "chain": r.chain,
                    "action": r.action,
                    "protocol": r.protocol,
                    "source": r.source,
                    "destination": r.destination,
                    "source_port": r.source_port,
                    "destination_port": r.destination_port,
                    "enabled": r.enabled,
                    "description": r.description,
                }
                for r in rules
            ],
        }

        return json.dumps(report, indent=2)
