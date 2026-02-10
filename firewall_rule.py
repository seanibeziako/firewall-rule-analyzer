"""
Firewall Rule Data Model

Defines the FirewallRule dataclass used throughout the analyzer to represent
parsed firewall rules in a normalized format regardless of the original
configuration source.
"""

from dataclasses import dataclass


@dataclass
class FirewallRule:
    """
    Normalized representation of a single firewall rule.

    Attributes:
        rule_number: Position/order of the rule in the original config.
        chain: The chain this rule belongs to (INPUT, OUTPUT, FORWARD, etc.).
        action: What to do with matching traffic (ACCEPT, DROP, REJECT, LOG).
        protocol: Network protocol (tcp, udp, icmp, all).
        source: Source IP address or CIDR range (0.0.0.0/0 means any).
        destination: Destination IP address or CIDR range.
        source_port: Source port or port range (0 means any).
        destination_port: Destination port or port range (0 means any).
        interface_in: Inbound network interface (e.g., eth0).
        interface_out: Outbound network interface.
        description: Optional human-readable description or comment.
        raw_rule: The original rule text before parsing.
        enabled: Whether the rule is currently active.
        log_enabled: Whether logging is enabled for this rule.
    """
    rule_number: int = 0
    chain: str = "INPUT"
    action: str = "DROP"
    protocol: str = "all"
    source: str = "0.0.0.0/0"
    destination: str = "0.0.0.0/0"
    source_port: str = "any"
    destination_port: str = "any"
    interface_in: str = ""
    interface_out: str = ""
    description: str = ""
    raw_rule: str = ""
    enabled: bool = True
    log_enabled: bool = False

    def is_any_source(self) -> bool:
        """Check if the source matches any IP address."""
        return self.source in ("0.0.0.0/0", "any", "*", "")

    def is_any_destination(self) -> bool:
        """Check if the destination matches any IP address."""
        return self.destination in ("0.0.0.0/0", "any", "*", "")

    def is_any_port(self, port_value: str) -> bool:
        """Check if a port value represents any/all ports."""
        return port_value in ("any", "0", "*", "", "all")

    def is_any_source_port(self) -> bool:
        """Check if the source port matches any port."""
        return self.is_any_port(self.source_port)

    def is_any_destination_port(self) -> bool:
        """Check if the destination port matches any port."""
        return self.is_any_port(self.destination_port)

    def is_allow_action(self) -> bool:
        """Check if this rule allows traffic."""
        return self.action.upper() in ("ACCEPT", "ALLOW", "PERMIT")

    def is_deny_action(self) -> bool:
        """Check if this rule denies traffic."""
        return self.action.upper() in ("DROP", "DENY", "REJECT", "BLOCK")

    def __str__(self) -> str:
        """Return a human-readable summary of the rule."""
        src_port = f":{self.source_port}" if not self.is_any_source_port() else ""
        dst_port = f":{self.destination_port}" if not self.is_any_destination_port() else ""
        return (
            f"Rule {self.rule_number}: {self.action} {self.protocol} "
            f"{self.source}{src_port} -> {self.destination}{dst_port} "
            f"[{self.chain}]"
        )
