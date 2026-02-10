'''
Analysis Engine

Core security analysis module that inspects parsed firewall rules to detect
misconfigurations, policy violations, and security weaknesses. Each check
produces findings with severity ratings and actionable recommendations.
'''

import ipaddress
from typing import List, Dict, Any
from firewall_rule import FirewallRule


# Ports commonly targeted by attackers or associated with insecure services
DANGEROUS_PORTS = {
    "21": ("FTP", "high", "FTP transmits credentials in cleartext"),
    "23": ("Telnet", "critical", "Telnet transmits all data in cleartext"),
    "25": ("SMTP", "medium", "SMTP can be abused for spam relay if misconfigured"),
    "69": ("TFTP", "high", "TFTP has no authentication mechanism"),
    "135": ("MS-RPC", "high", "MS-RPC is frequently targeted by malware"),
    "137": ("NetBIOS-NS", "high", "NetBIOS can leak system information"),
    "138": ("NetBIOS-DGM", "high", "NetBIOS can leak system information"),
    "139": ("NetBIOS-SSN", "high", "NetBIOS session service is commonly exploited"),
    "445": ("SMB", "critical", "SMB is a primary target for ransomware and worms"),
    "1433": ("MSSQL", "high", "Database ports should not be exposed externally"),
    "1434": ("MSSQL-Browser", "high", "Database browser can reveal server details"),
    "3306": ("MySQL", "high", "Database ports should not be exposed externally"),
    "3389": ("RDP", "critical", "RDP is a top target for brute-force attacks"),
    "5432": ("PostgreSQL", "high", "Database ports should not be exposed externally"),
    "5900": ("VNC", "high", "VNC often lacks strong authentication"),
    "5985": ("WinRM-HTTP", "high", "WinRM over HTTP is unencrypted"),
    "6379": ("Redis", "high", "Redis often runs without authentication"),
    "8080": ("HTTP-Alt", "medium", "Alternative HTTP port may host unmonitored services"),
    "27017": ("MongoDB", "high", "MongoDB has a history of misconfiguration exposures"),
}


class AnalysisEngine:
    '''Security analysis engine for firewall rule evaluation.'''

    def analyze(self, rules: List[FirewallRule]) -> List[Dict[str, Any]]:
        '''Run all security checks against the provided rules.'''
        findings = []
        findings.extend(self._check_overly_permissive(rules))
        findings.extend(self._check_dangerous_ports(rules))
        findings.extend(self._check_shadow_rules(rules))
        findings.extend(self._check_redundant_rules(rules))
        findings.extend(self._check_missing_default_deny(rules))
        findings.extend(self._check_broad_source_ranges(rules))
        findings.extend(self._check_disabled_rules(rules))
        findings.extend(self._check_missing_logging(rules))
        for i, finding in enumerate(findings, start=1):
            finding["id"] = i
        return findings

    def _check_overly_permissive(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Detect rules that allow all traffic (any/any/any permit).'''
        findings = []
        for rule in rules:
            if not rule.enabled or not rule.is_allow_action():
                continue

            if (rule.is_any_source() and rule.is_any_destination()
                    and rule.is_any_source_port() and rule.is_any_destination_port()
                    and rule.protocol == "all"):
                findings.append({
                    "finding_id": "PERM-001",
                    "title": "Overly permissive rule - allows all traffic",
                    "severity": "critical",
                    "risk_score": 95,
                    "rule_number": rule.rule_number,
                    "rule_text": str(rule),
                    "description": (
                        f"Rule {rule.rule_number} in chain {rule.chain} permits all "
                        f"traffic from any source to any destination on all ports and "
                        f"protocols. This effectively disables the firewall for "
                        f"matching traffic."
                    ),
                    "recommendation": (
                        "Replace this rule with specific allow rules for only the "
                        "traffic that is required. Follow the principle of least "
                        "privilege by specifying exact source/destination IPs, "
                        "ports, and protocols needed."
                    ),
                })

            elif (rule.is_any_source() and rule.is_any_destination_port()
                  and rule.protocol != "icmp"):
                findings.append({
                    "finding_id": "PERM-002",
                    "title": "Permissive rule - any source with open ports",
                    "severity": "high",
                    "risk_score": 75,
                    "rule_number": rule.rule_number,
                    "rule_text": str(rule),
                    "description": (
                        f"Rule {rule.rule_number} allows traffic from any source "
                        f"address to all destination ports. This creates a wide "
                        f"attack surface."
                    ),
                    "recommendation": (
                        "Restrict the source addresses to known, trusted networks "
                        "and limit destination ports to only those required for "
                        "the service."
                    ),
                })
        return findings

    def _check_dangerous_ports(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Identify rules allowing traffic on dangerous service ports.'''
        findings = []
        for rule in rules:
            if not rule.enabled or not rule.is_allow_action():
                continue
            port = rule.destination_port
            if port in DANGEROUS_PORTS:
                service_name, sev, reason = DANGEROUS_PORTS[port]
                if rule.is_any_source():
                    if sev == "medium":
                        sev = "high"
                    elif sev == "high":
                        sev = "critical"
                risk_map = {"low": 25, "medium": 50, "high": 75, "critical": 90}
                findings.append({
                    "finding_id": "PORT-001",
                    "title": f"Dangerous port allowed - {service_name} ({port})",
                    "severity": sev,
                    "risk_score": risk_map.get(sev, 50),
                    "rule_number": rule.rule_number,
                    "rule_text": str(rule),
                    "description": (
                        f"Rule {rule.rule_number} allows inbound {service_name} "
                        f"traffic on port {port}. {reason}."
                    ),
                    "recommendation": (
                        f"If {service_name} access is required, restrict the source "
                        f"IP range to trusted management networks only. Consider "
                        f"using a VPN or encrypted alternative. If not needed, "
                        f"remove this rule."
                    ),
                })
        return findings

    def _check_shadow_rules(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Detect rules shadowed by broader earlier rules in the same chain.'''
        findings = []
        for i, later_rule in enumerate(rules):
            if not later_rule.enabled:
                continue
            for earlier_rule in rules[:i]:
                if not earlier_rule.enabled:
                    continue
                if earlier_rule.chain != later_rule.chain:
                    continue
                if self._rule_covers(earlier_rule, later_rule):
                    if earlier_rule.action != later_rule.action:
                        findings.append({
                            "finding_id": "SHADOW-001",
                            "title": "Shadow rule with conflicting action",
                            "severity": "high",
                            "risk_score": 80,
                            "rule_number": later_rule.rule_number,
                            "rule_text": str(later_rule),
                            "description": (
                                f"Rule {later_rule.rule_number} ({later_rule.action}) "
                                f"is shadowed by rule {earlier_rule.rule_number} "
                                f"({earlier_rule.action}). The earlier rule matches "
                                f"all traffic that the later rule would match, but "
                                f"with a different action. The later rule will never "
                                f"be evaluated."
                            ),
                            "recommendation": (
                                f"Review the intent of rules {earlier_rule.rule_number} "
                                f"and {later_rule.rule_number}. If rule "
                                f"{later_rule.rule_number} should take effect, move it "
                                f"above rule {earlier_rule.rule_number} or make the "
                                f"earlier rule more specific."
                            ),
                        })
                    else:
                        findings.append({
                            "finding_id": "SHADOW-002",
                            "title": "Shadow rule - unreachable",
                            "severity": "low",
                            "risk_score": 20,
                            "rule_number": later_rule.rule_number,
                            "rule_text": str(later_rule),
                            "description": (
                                f"Rule {later_rule.rule_number} is shadowed by rule "
                                f"{earlier_rule.rule_number}. Both rules have the "
                                f"same action ({later_rule.action}), so the later "
                                f"rule is redundant and will never be reached."
                            ),
                            "recommendation": (
                                "Remove the shadowed rule to simplify the ruleset "
                                "and improve readability."
                            ),
                        })
        return findings

    def _check_redundant_rules(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Find duplicate rules with identical match criteria and actions.'''
        findings = []
        seen = {}
        for rule in rules:
            if not rule.enabled:
                continue
            sig = (
                rule.chain, rule.action, rule.protocol,
                rule.source, rule.destination,
                rule.source_port, rule.destination_port
            )
            if sig in seen:
                findings.append({
                    "finding_id": "REDU-001",
                    "title": "Redundant duplicate rule",
                    "severity": "low",
                    "risk_score": 15,
                    "rule_number": rule.rule_number,
                    "rule_text": str(rule),
                    "description": (
                        f"Rule {rule.rule_number} is a duplicate of rule "
                        f"{seen[sig]}. Both rules have identical chain, action, "
                        f"protocol, source, destination, and port settings."
                    ),
                    "recommendation": (
                        f"Remove rule {rule.rule_number} as it duplicates rule "
                        f"{seen[sig]}. Keeping duplicate rules adds unnecessary "
                        f"processing overhead and clutters the configuration."
                    ),
                })
            else:
                seen[sig] = rule.rule_number
        return findings

    def _check_missing_default_deny(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Check whether the ruleset ends with an explicit deny-all rule.'''
        findings = []
        chains = {}
        for rule in rules:
            if rule.enabled:
                chains.setdefault(rule.chain, []).append(rule)
        for chain_name, chain_rules in chains.items():
            if not chain_rules:
                continue
            last_rule = chain_rules[-1]
            is_deny_all = (
                last_rule.is_deny_action()
                and last_rule.is_any_source()
                and last_rule.is_any_destination()
                and last_rule.protocol == "all"
            )
            if not is_deny_all:
                findings.append({
                    "finding_id": "POLICY-001",
                    "title": f"Missing default deny rule in {chain_name} chain",
                    "severity": "high",
                    "risk_score": 85,
                    "rule_number": 0,
                    "rule_text": f"Chain: {chain_name}",
                    "description": (
                        f"The {chain_name} chain does not end with an explicit "
                        f"deny-all rule. Without a default deny policy, any "
                        f"traffic not matching a specific rule may be allowed "
                        f"through, creating an open-by-default posture."
                    ),
                    "recommendation": (
                        f"Add a deny-all rule at the end of the {chain_name} "
                        f"chain (e.g., DROP all from 0.0.0.0/0 to 0.0.0.0/0). "
                        f"This ensures a closed-by-default security posture "
                        f"where only explicitly permitted traffic is allowed."
                    ),
                })
        return findings

    def _check_broad_source_ranges(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Flag allow rules with excessively broad source CIDR ranges.'''
        findings = []
        for rule in rules:
            if not rule.enabled or not rule.is_allow_action():
                continue
            if rule.is_any_source():
                continue
            try:
                network = ipaddress.ip_network(rule.source, strict=False)
                prefix_len = network.prefixlen
                if prefix_len <= 8:
                    findings.append({
                        "finding_id": "SCOPE-001",
                        "title": "Excessively broad source network",
                        "severity": "medium",
                        "risk_score": 55,
                        "rule_number": rule.rule_number,
                        "rule_text": str(rule),
                        "description": (
                            f"Rule {rule.rule_number} allows traffic from "
                            f"{rule.source}, which is a /{prefix_len} network "
                            f"containing approximately "
                            f"{network.num_addresses:,} addresses. This is "
                            f"an unusually broad source range."
                        ),
                        "recommendation": (
                            "Narrow the source IP range to only the specific "
                            "subnets that require access. Use /16 or smaller "
                            "ranges where possible."
                        ),
                    })
            except ValueError:
                pass
        return findings

    def _check_disabled_rules(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Flag disabled rules that may indicate incomplete configuration.'''
        findings = []
        disabled_count = sum(1 for r in rules if not r.enabled)
        if disabled_count > 0:
            findings.append({
                "finding_id": "CONFIG-001",
                "title": f"Disabled rules detected ({disabled_count} found)",
                "severity": "low",
                "risk_score": 10,
                "rule_number": 0,
                "rule_text": f"{disabled_count} disabled rules",
                "description": (
                    f"The configuration contains {disabled_count} disabled "
                    f"rule(s). Disabled rules may indicate incomplete changes "
                    f"or troubleshooting artifacts left behind."
                ),
                "recommendation": (
                    "Review disabled rules and either re-enable them if still "
                    "needed or remove them to keep the configuration clean."
                ),
            })
        return findings

    def _check_missing_logging(self, rules: List[FirewallRule]) -> List[Dict]:
        '''Check if deny rules have logging enabled.'''
        findings = []
        deny_rules = [r for r in rules if r.enabled and r.is_deny_action()]
        log_rules = [r for r in rules if r.enabled and r.log_enabled]
        if deny_rules and not log_rules:
            findings.append({
                "finding_id": "LOG-001",
                "title": "No logging rules configured",
                "severity": "medium",
                "risk_score": 60,
                "rule_number": 0,
                "rule_text": "No LOG rules found",
                "description": (
                    f"The configuration contains {len(deny_rules)} deny rules "
                    f"but no LOG rules. Without logging, blocked connection "
                    f"attempts are invisible, hindering threat detection and "
                    f"incident response."
                ),
                "recommendation": (
                    "Add LOG rules before deny rules for critical chains. "
                    "This enables monitoring of blocked traffic for security "
                    "analysis and compliance requirements."
                ),
            })
        return findings

    def _rule_covers(self, broad: FirewallRule, narrow: FirewallRule) -> bool:
        '''Determine if the broad rule completely covers the narrow rule.'''
        if broad.protocol != "all" and broad.protocol != narrow.protocol:
            return False
        if not broad.is_any_source():
            if broad.source != narrow.source:
                try:
                    broad_net = ipaddress.ip_network(broad.source, strict=False)
                    narrow_net = ipaddress.ip_network(narrow.source, strict=False)
                    if not self._network_contains(broad_net, narrow_net):
                        return False
                except ValueError:
                    return False
        if not broad.is_any_destination():
            if broad.destination != narrow.destination:
                try:
                    broad_net = ipaddress.ip_network(broad.destination, strict=False)
                    narrow_net = ipaddress.ip_network(narrow.destination, strict=False)
                    if not self._network_contains(broad_net, narrow_net):
                        return False
                except ValueError:
                    return False
        if not broad.is_any_destination_port():
            if broad.destination_port != narrow.destination_port:
                return False
        if not broad.is_any_source_port():
            if broad.source_port != narrow.source_port:
                return False
        return True

    def _network_contains(self, outer, inner) -> bool:
        '''Check if the outer network completely contains the inner network.'''
        return (
            inner.network_address >= outer.network_address
            and inner.broadcast_address <= outer.broadcast_address
        )
