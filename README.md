# Firewall Rule Analyzer

A Python-based security tool that parses firewall configurations and rulesets to detect misconfigurations, policy violations, and security weaknesses. The analyzer supports multiple input formats and produces detailed reports with severity ratings and actionable remediation guidance.

## What It Detects

| Check | Description | Severity |
|-------|-------------|----------|
| Overly Permissive Rules | Rules that allow all traffic (any/any/any) | Critical |
| Dangerous Port Exposure | Services like Telnet, RDP, SMB exposed to untrusted networks | Critical/High |
| Shadow Rules | Rules that are unreachable due to broader rules earlier in the chain | High/Low |
| Redundant/Duplicate Rules | Identical rules that add processing overhead | Low |
| Missing Default Deny | Chains without an explicit deny-all rule at the end | High |
| Broad Source Ranges | Allow rules with excessively wide source CIDR ranges | Medium |
| Missing Logging | Deny rules without corresponding LOG rules | Medium |
| Disabled Rules | Inactive rules that may indicate incomplete changes | Low |

## Features

- **Multi-format parsing** - Supports iptables, CSV, and JSON rule formats
- **Comprehensive analysis** - Eight distinct security checks with intelligent detection logic
- **Risk scoring** - Each finding receives a 0-100 risk score for prioritization
- **Shadow rule detection** - Identifies unreachable rules caused by ordering conflicts
- **Network-aware analysis** - CIDR range comparison for subnet containment checks
- **Recommendation engine** - Every finding includes specific remediation guidance
- **Flexible output** - Human-readable text reports or structured JSON for tool integration
- **Severity filtering** - Filter findings by minimum severity level
- **Exit codes** - Returns non-zero exit codes when critical/high findings are detected, suitable for CI/CD pipelines

## Supported Formats

### iptables
Standard `iptables-save` output format. The parser extracts chain, protocol, source/destination addresses, ports, interfaces, and actions from rule lines.

### CSV
Generic comma-separated format with a header row. Useful for vendor-neutral rule exports or manually maintained rule inventories.

### JSON
Structured JSON with a `rules` array. Each rule object contains fields matching the normalized rule model. Supports both top-level arrays and objects with a `rules` key.

## Installation

```bash
git clone https://github.com/seanibeziako/firewall-rule-analyzer.git
cd firewall-rule-analyzer
pip install -r requirements.txt
```

## Usage

### Basic Analysis

```bash
# Analyze iptables rules
python firewall_analyzer.py -f iptables -i sample_configs/iptables_rules.txt

# Analyze CSV rules
python firewall_analyzer.py -f csv -i sample_configs/firewall_rules.csv

# Analyze JSON rules
python firewall_analyzer.py -f json -i sample_configs/firewall_rules.json
```

### Advanced Options

```bash
# Output as JSON
python firewall_analyzer.py -f json -i sample_configs/firewall_rules.json --output-format json

# Save report to file
python firewall_analyzer.py -f iptables -i sample_configs/iptables_rules.txt -o report.txt

# Show only high and critical findings
python firewall_analyzer.py -f csv -i sample_configs/firewall_rules.csv --severity high

# Verbose mode
python firewall_analyzer.py -f iptables -i sample_configs/iptables_rules.txt -v
```

### Running Tests

```bash
python -m pytest tests/ -v
```
## Sample Output

```
========================================================================
FIREWALL RULE ANALYSIS REPORT
========================================================================
Date: 2026-02-09 20:00:00
Total rules analyzed: 13
Total findings: 14

----------------------------------------
SEVERITY SUMMARY
----------------------------------------
  CRITICAL  :   4  ####
  HIGH      :   5  #####
  MEDIUM    :   2  ##
  LOW       :   3  ###

  Average risk score: 62.5/100
  Highest risk score: 95/100
  Overall assessment: HIGH - Significant issues require attention

========================================================================
DETAILED FINDINGS
========================================================================

[PERM-001] Overly permissive rule - allows all traffic
  Severity:       CRITICAL
  Risk Score:     95/100
  Affected Rule:  7
  Description:    Rule 7 in chain INPUT permits all traffic from any
                  source to any destination on all ports and protocols.
                  This effectively disables the firewall for matching
                  traffic.
  Recommendation: Replace this rule with specific allow rules for only
                  the traffic that is required. Follow the principle of
                  least privilege.

[PORT-001] Dangerous port allowed - Telnet (23)
  Severity:       CRITICAL
  Risk Score:     90/100
  Affected Rule:  4
  Description:    Rule 4 allows inbound Telnet traffic on port 23.
                  Telnet transmits all data in cleartext.
  Recommendation: If Telnet access is required, restrict the source IP
                  range to trusted management networks only. Consider
                  using SSH as a secure alternative.
```

## Project Structure

```
firewall-rule-analyzer/
    firewall_analyzer.py    # Main entry point and CLI
    firewall_rule.py        # FirewallRule data model
    rule_parser.py          # Multi-format rule parser
    analysis_engine.py      # Security analysis checks
    report_generator.py     # Text and JSON report output
    requirements.txt        # Python dependencies
    sample_configs/         # Example firewall configurations
        iptables_rules.txt  # Sample iptables-save format
        firewall_rules.csv  # Sample CSV format
        firewall_rules.json # Sample JSON format
    tests/                  # Unit test suite
        test_analyzer.py    # Tests for all components
```

## Technologies Used

- **Python 3.8+** - Core language
- **ipaddress** - CIDR range parsing and subnet containment checks
- **dataclasses** - Structured rule representation
- **argparse** - Command-line interface
- **csv / json** - Multi-format input parsing
- **unittest** - Test framework
- **tabulate** - Table formatting for reports

## About the Author

Sean Ibeziako - Cybersecurity student with a 3.8 GPA, pursuing CompTIA A+ and Security+ certifications. Experienced in IT support with a focus on security operations. Building hands-on projects to develop practical skills in threat detection, vulnerability assessment, and security automation. Targeting SOC Analyst roles where analytical thinking and technical skills combine to protect organizational assets.

- GitHub: [seanibeziako](https://github.com/seanibeziako)
