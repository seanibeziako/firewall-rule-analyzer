'''
Test suite for the Firewall Rule Analyzer.

Validates the rule parser, analysis engine, and report generator
against known configurations and expected findings.
'''

import os
import sys
import json
import unittest

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from firewall_rule import FirewallRule
from rule_parser import RuleParser
from analysis_engine import AnalysisEngine
from report_generator import ReportGenerator


class TestFirewallRule(unittest.TestCase):
    '''Tests for the FirewallRule data model.'''

    def test_default_rule(self):
        '''Default rule should have safe defaults.'''
        rule = FirewallRule()
        self.assertEqual(rule.action, "DROP")
        self.assertEqual(rule.protocol, "all")
        self.assertTrue(rule.enabled)

    def test_any_source_detection(self):
        '''Should detect various representations of any source.'''
        rule = FirewallRule(source="0.0.0.0/0")
        self.assertTrue(rule.is_any_source())
        rule.source = "any"
        self.assertTrue(rule.is_any_source())
        rule.source = "192.168.1.0/24"
        self.assertFalse(rule.is_any_source())

    def test_allow_action_detection(self):
        '''Should detect allow-type actions.'''
        for action in ["ACCEPT", "ALLOW", "PERMIT"]:
            rule = FirewallRule(action=action)
            self.assertTrue(rule.is_allow_action())

    def test_deny_action_detection(self):
        '''Should detect deny-type actions.'''
        for action in ["DROP", "DENY", "REJECT", "BLOCK"]:
            rule = FirewallRule(action=action)
            self.assertTrue(rule.is_deny_action())


class TestRuleParser(unittest.TestCase):
    '''Tests for the multi-format rule parser.'''

    def setUp(self):
        self.parser = RuleParser()
        self.sample_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "sample_configs"
        )

    def test_parse_iptables(self):
        '''Should parse iptables format rules.'''
        filepath = os.path.join(self.sample_dir, "iptables_rules.txt")
        if os.path.exists(filepath):
            rules = self.parser.parse(filepath, "iptables")
            self.assertGreater(len(rules), 0)
            self.assertIsInstance(rules[0], FirewallRule)

    def test_parse_csv(self):
        '''Should parse CSV format rules.'''
        filepath = os.path.join(self.sample_dir, "firewall_rules.csv")
        if os.path.exists(filepath):
            rules = self.parser.parse(filepath, "csv")
            self.assertGreater(len(rules), 0)
            self.assertEqual(rules[0].chain, "INPUT")

    def test_parse_json(self):
        '''Should parse JSON format rules.'''
        filepath = os.path.join(self.sample_dir, "firewall_rules.json")
        if os.path.exists(filepath):
            rules = self.parser.parse(filepath, "json")
            self.assertGreater(len(rules), 0)

    def test_invalid_format(self):
        '''Should raise error for unsupported format.'''
        with self.assertRaises(ValueError):
            self.parser.parse("dummy.txt", "xml")


class TestAnalysisEngine(unittest.TestCase):
    '''Tests for the security analysis engine.'''

    def setUp(self):
        self.engine = AnalysisEngine()

    def test_detect_overly_permissive(self):
        '''Should detect any/any/any allow rules.'''
        rules = [
            FirewallRule(
                rule_number=1, action="ACCEPT", protocol="all",
                source="0.0.0.0/0", destination="0.0.0.0/0",
                source_port="any", destination_port="any",
            )
        ]
        findings = self.engine.analyze(rules)
        perm_findings = [f for f in findings if f["finding_id"] == "PERM-001"]
        self.assertGreater(len(perm_findings), 0)

    def test_detect_dangerous_port(self):
        '''Should detect rules allowing dangerous ports.'''
        rules = [
            FirewallRule(
                rule_number=1, action="ACCEPT", protocol="tcp",
                source="0.0.0.0/0", destination_port="23",
            )
        ]
        findings = self.engine.analyze(rules)
        port_findings = [f for f in findings if f["finding_id"] == "PORT-001"]
        self.assertGreater(len(port_findings), 0)

    def test_detect_redundant_rules(self):
        '''Should detect duplicate rules.'''
        rules = [
            FirewallRule(
                rule_number=1, action="ACCEPT", protocol="tcp",
                source="10.1.0.0/24", destination="192.168.1.10",
                destination_port="22",
            ),
            FirewallRule(
                rule_number=2, action="ACCEPT", protocol="tcp",
                source="10.1.0.0/24", destination="192.168.1.10",
                destination_port="22",
            ),
        ]
        findings = self.engine.analyze(rules)
        redu_findings = [f for f in findings if f["finding_id"] == "REDU-001"]
        self.assertGreater(len(redu_findings), 0)

    def test_detect_missing_default_deny(self):
        '''Should flag chains without a deny-all rule at the end.'''
        rules = [
            FirewallRule(
                rule_number=1, action="ACCEPT", protocol="tcp",
                destination_port="80",
            )
        ]
        findings = self.engine.analyze(rules)
        policy_findings = [f for f in findings if f["finding_id"] == "POLICY-001"]
        self.assertGreater(len(policy_findings), 0)

    def test_no_false_positive_on_deny_all(self):
        '''Should not flag missing deny-all when one exists.'''
        rules = [
            FirewallRule(
                rule_number=1, action="ACCEPT", protocol="tcp",
                destination_port="80",
            ),
            FirewallRule(
                rule_number=2, action="DROP", protocol="all",
                source="0.0.0.0/0", destination="0.0.0.0/0",
            ),
        ]
        findings = self.engine.analyze(rules)
        policy_findings = [f for f in findings if f["finding_id"] == "POLICY-001"]
        self.assertEqual(len(policy_findings), 0)


class TestReportGenerator(unittest.TestCase):
    '''Tests for the report generator.'''

    def setUp(self):
        self.reporter = ReportGenerator()
        self.rules = [
            FirewallRule(rule_number=1, action="ACCEPT", protocol="tcp",
                        destination_port="80")
        ]
        self.findings = [{
            "finding_id": "TEST-001",
            "title": "Test finding",
            "severity": "high",
            "risk_score": 75,
            "rule_number": 1,
            "rule_text": "Rule 1",
            "description": "Test description",
            "recommendation": "Test recommendation",
        }]

    def test_text_report_generation(self):
        '''Should produce a non-empty text report.'''
        report = self.reporter.generate_text(self.rules, self.findings)
        self.assertIn("FIREWALL RULE ANALYSIS REPORT", report)
        self.assertIn("TEST-001", report)

    def test_json_report_generation(self):
        '''Should produce valid JSON output.'''
        report = self.reporter.generate_json(self.rules, self.findings)
        data = json.loads(report)
        self.assertIn("summary", data)
        self.assertEqual(data["summary"]["total_findings"], 1)

    def test_empty_findings_report(self):
        '''Should handle case with no findings.'''
        report = self.reporter.generate_text(self.rules, [])
        self.assertIn("No security issues detected", report)


if __name__ == "__main__":
    unittest.main()
