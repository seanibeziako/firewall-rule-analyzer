"""
Firewall Rule Parser

Supports parsing firewall rules from multiple formats:
- iptables: Standard Linux iptables-save output
- CSV: Generic comma-separated format for vendor-neutral rules
- JSON: Structured JSON rule definitions
"""

import csv
import json
import re
from typing import List

from firewall_rule import FirewallRule


class RuleParser:
    """
    Multi-format parser for firewall rule configurations.

    Reads firewall rules from various file formats and normalizes
    them into FirewallRule objects for consistent analysis.
    """

    def parse(self, filepath: str, format_type: str) -> List[FirewallRule]:
        """
        Parse a firewall configuration file into a list of FirewallRule objects.

        Args:
            filepath: Path to the configuration file.
            format_type: One of iptables, csv, or json.

        Returns:
            List of parsed FirewallRule objects.

        Raises:
            ValueError: If the format type is not supported.
            FileNotFoundError: If the file does not exist.
        """
        parsers = {
            "iptables": self._parse_iptables,
            "csv": self._parse_csv,
            "json": self._parse_json,
        }

        if format_type not in parsers:
            raise ValueError(f"Unsupported format: {format_type}")

        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()

        rules = parsers[format_type](content)

        # Assign rule numbers if not already set
        for i, rule in enumerate(rules, start=1):
            if rule.rule_number == 0:
                rule.rule_number = i

        return rules

    def _parse_iptables(self, content: str) -> List[FirewallRule]:
        """
        Parse iptables-save format rules.

        Handles standard iptables syntax including:
        -A (append to chain), -p (protocol), -s (source), -d (destination),
        --sport (source port), --dport (destination port), -i/-o (interfaces),
        -j (target/action), -m comment --comment (descriptions).
        """
        rules = []

        for line in content.strip().splitlines():
            line = line.strip()

            # Skip empty lines, comments, and non-rule lines
            if not line or line.startswith("#"):
                continue

            # Skip chain policy lines and table declarations
            if line.startswith(":") or line.startswith("*") or line == "COMMIT":
                continue

            # Only process rule append lines
            if not line.startswith("-A"):
                continue

            rule = FirewallRule()
            rule.raw_rule = line

            # Extract chain name
            chain_match = re.search(r"-A\s+(\w+)", line)
            if chain_match:
                rule.chain = chain_match.group(1)

            # Extract protocol
            proto_match = re.search(r"-p\s+(\w+)", line)
            if proto_match:
                rule.protocol = proto_match.group(1).lower()

            # Extract source address
            src_match = re.search(r"-s\s+([\d./]+)", line)
            if src_match:
                rule.source = src_match.group(1)

            # Extract destination address
            dst_match = re.search(r"-d\s+([\d./]+)", line)
            if dst_match:
                rule.destination = dst_match.group(1)

            # Extract source port
            sport_match = re.search(r"--sport\s+(\S+)", line)
            if sport_match:
                rule.source_port = sport_match.group(1)

            # Extract destination port
            dport_match = re.search(r"--dport\s+(\S+)", line)
            if dport_match:
                rule.destination_port = dport_match.group(1)

            # Extract input interface
            iface_in_match = re.search(r"-i\s+(\S+)", line)
            if iface_in_match:
                rule.interface_in = iface_in_match.group(1)

            # Extract output interface
            iface_out_match = re.search(r"-o\s+(\S+)", line)
            if iface_out_match:
                rule.interface_out = iface_out_match.group(1)

            # Extract action/target
            action_match = re.search(r"-j\s+(\w+)", line)
            if action_match:
                rule.action = action_match.group(1)

            # Extract comment/description (quoted or unquoted)
            comment_match = re.search(r'--comment\s+"([^"]*)"', line)
            if not comment_match:
                comment_match = re.search(r"--comment\s+(\S+)", line)
            if comment_match:
                rule.description = comment_match.group(1)

            # Check for LOG target
            if rule.action == "LOG":
                rule.log_enabled = True

            rules.append(rule)

        return rules

    def _parse_csv(self, content: str) -> List[FirewallRule]:
        """
        Parse CSV-formatted firewall rules.

        Expected CSV columns (header row required):
        rule_number, chain, action, protocol, source, destination,
        source_port, destination_port, description, enabled
        """
        rules = []
        reader = csv.DictReader(content.strip().splitlines())

        for row in reader:
            rule = FirewallRule()
            rule.raw_rule = str(row)

            rule.rule_number = int(row.get("rule_number", 0))
            rule.chain = row.get("chain", "INPUT").strip()
            rule.action = row.get("action", "DROP").strip()
            rule.protocol = row.get("protocol", "all").strip().lower()
            rule.source = row.get("source", "0.0.0.0/0").strip()
            rule.destination = row.get("destination", "0.0.0.0/0").strip()
            rule.source_port = row.get("source_port", "any").strip()
            rule.destination_port = row.get("destination_port", "any").strip()
            rule.description = row.get("description", "").strip()
            rule.interface_in = row.get("interface_in", "").strip()
            rule.interface_out = row.get("interface_out", "").strip()

            # Parse enabled flag
            enabled_val = row.get("enabled", "true").strip().lower()
            rule.enabled = enabled_val in ("true", "yes", "1", "")

            rules.append(rule)

        return rules

    def _parse_json(self, content: str) -> List[FirewallRule]:
        """
        Parse JSON-formatted firewall rules.

        Expects a JSON object with a 'rules' array, where each rule has
        fields matching the FirewallRule attributes.
        """
        rules = []
        data = json.loads(content)

        # Support both a top-level list and a dict with a 'rules' key
        rule_list = data if isinstance(data, list) else data.get("rules", [])

        for item in rule_list:
            rule = FirewallRule()
            rule.raw_rule = json.dumps(item)

            rule.rule_number = item.get("rule_number", 0)
            rule.chain = item.get("chain", "INPUT")
            rule.action = item.get("action", "DROP")
            rule.protocol = item.get("protocol", "all").lower()
            rule.source = item.get("source", "0.0.0.0/0")
            rule.destination = item.get("destination", "0.0.0.0/0")
            rule.source_port = str(item.get("source_port", "any"))
            rule.destination_port = str(item.get("destination_port", "any"))
            rule.interface_in = item.get("interface_in", "")
            rule.interface_out = item.get("interface_out", "")
            rule.description = item.get("description", "")
            rule.enabled = item.get("enabled", True)
            rule.log_enabled = item.get("log_enabled", False)

            rules.append(rule)

        return rules
