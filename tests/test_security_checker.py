"""Tests for Security Compliance Checker."""
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.security_checker import (
    SecurityChecker,
    IAMPolicyConfig,
    S3BucketSecurityConfig,
    NetworkConfig,
    EKSSecurityConfig,
    ComplianceLevel,
    CheckCategory,
)


class TestIAMChecks:
    def setup_method(self):
        self.checker = SecurityChecker()

    def test_wildcard_resource_fails(self):
        cfg = IAMPolicyConfig("test-policy", has_wildcard_resource=True)
        checks = self.checker.check_iam_policy(cfg)
        iam001 = [c for c in checks if c.check_id == "IAM-001"]
        assert iam001[0].level == ComplianceLevel.FAIL

    def test_scoped_resource_passes(self):
        cfg = IAMPolicyConfig("test-policy", has_wildcard_resource=False)
        checks = self.checker.check_iam_policy(cfg)
        iam001 = [c for c in checks if c.check_id == "IAM-001"]
        assert iam001[0].level == ComplianceLevel.PASS

    def test_wildcard_action_fails(self):
        cfg = IAMPolicyConfig("test-policy", has_wildcard_action=True)
        checks = self.checker.check_iam_policy(cfg)
        iam002 = [c for c in checks if c.check_id == "IAM-002"]
        assert iam002[0].level == ComplianceLevel.FAIL

    def test_no_mfa_warns(self):
        cfg = IAMPolicyConfig("test-policy", enforces_mfa=False)
        checks = self.checker.check_iam_policy(cfg)
        iam003 = [c for c in checks if c.check_id == "IAM-003"]
        assert iam003[0].level == ComplianceLevel.WARN

    def test_mfa_enforced_passes(self):
        cfg = IAMPolicyConfig("test-policy", enforces_mfa=True)
        checks = self.checker.check_iam_policy(cfg)
        iam003 = [c for c in checks if c.check_id == "IAM-003"]
        assert iam003[0].level == ComplianceLevel.PASS

    def test_root_access_fails(self):
        cfg = IAMPolicyConfig("test-policy", allows_root_access=True)
        checks = self.checker.check_iam_policy(cfg)
        iam004 = [c for c in checks if c.check_id == "IAM-004"]
        assert iam004[0].level == ComplianceLevel.FAIL

    def test_secure_policy_all_pass(self):
        cfg = IAMPolicyConfig("good-policy",
                              has_wildcard_resource=False,
                              has_wildcard_action=False,
                              enforces_mfa=True,
                              allows_root_access=False)
        checks = self.checker.check_iam_policy(cfg)
        assert all(c.level == ComplianceLevel.PASS for c in checks)


class TestS3Checks:
    def setup_method(self):
        self.checker = SecurityChecker()

    def test_no_encryption_fails(self):
        cfg = S3BucketSecurityConfig("test-bucket", encryption_enabled=False)
        checks = self.checker.check_s3_security(cfg)
        s3001 = [c for c in checks if c.check_id == "S3-001"]
        assert s3001[0].level == ComplianceLevel.FAIL

    def test_encryption_passes(self):
        cfg = S3BucketSecurityConfig("test-bucket", encryption_enabled=True)
        checks = self.checker.check_s3_security(cfg)
        s3001 = [c for c in checks if c.check_id == "S3-001"]
        assert s3001[0].level == ComplianceLevel.PASS

    def test_public_access_fails(self):
        cfg = S3BucketSecurityConfig("test-bucket", public_access_blocked=False)
        checks = self.checker.check_s3_security(cfg)
        s3002 = [c for c in checks if c.check_id == "S3-002"]
        assert s3002[0].level == ComplianceLevel.FAIL

    def test_no_logging_warns(self):
        cfg = S3BucketSecurityConfig("test-bucket", logging_enabled=False)
        checks = self.checker.check_s3_security(cfg)
        s3003 = [c for c in checks if c.check_id == "S3-003"]
        assert s3003[0].level == ComplianceLevel.WARN


class TestNetworkChecks:
    def setup_method(self):
        self.checker = SecurityChecker()

    def test_no_flow_logs_fails(self):
        cfg = NetworkConfig("vpc-123", has_flow_logs=False)
        checks = self.checker.check_network_security(cfg)
        net001 = [c for c in checks if c.check_id == "NET-001"]
        assert net001[0].level == ComplianceLevel.FAIL

    def test_flow_logs_enabled_passes(self):
        cfg = NetworkConfig("vpc-123", has_flow_logs=True)
        checks = self.checker.check_network_security(cfg)
        net001 = [c for c in checks if c.check_id == "NET-001"]
        assert net001[0].level == ComplianceLevel.PASS

    def test_ssh_from_anywhere_fails(self):
        cfg = NetworkConfig("vpc-123", allows_ssh_from_anywhere=True)
        checks = self.checker.check_network_security(cfg)
        net002 = [c for c in checks if c.check_id == "NET-002"]
        assert net002[0].level == ComplianceLevel.FAIL

    def test_private_subnets_pass(self):
        cfg = NetworkConfig("vpc-123", has_private_subnets=True)
        checks = self.checker.check_network_security(cfg)
        net003 = [c for c in checks if c.check_id == "NET-003"]
        assert net003[0].level == ComplianceLevel.PASS


class TestEKSChecks:
    def setup_method(self):
        self.checker = SecurityChecker()

    def test_public_only_endpoint_fails(self):
        cfg = EKSSecurityConfig("test-cluster", private_endpoint=False, public_endpoint=True)
        checks = self.checker.check_eks_security(cfg)
        eks001 = [c for c in checks if c.check_id == "EKS-001"]
        assert eks001[0].level == ComplianceLevel.FAIL

    def test_private_endpoint_passes(self):
        cfg = EKSSecurityConfig("test-cluster", private_endpoint=True)
        checks = self.checker.check_eks_security(cfg)
        eks001 = [c for c in checks if c.check_id == "EKS-001"]
        assert eks001[0].level == ComplianceLevel.PASS

    def test_no_secrets_encryption_fails(self):
        cfg = EKSSecurityConfig("test-cluster", secrets_encryption=False)
        checks = self.checker.check_eks_security(cfg)
        eks002 = [c for c in checks if c.check_id == "EKS-002"]
        assert eks002[0].level == ComplianceLevel.FAIL

    def test_no_logging_warns(self):
        cfg = EKSSecurityConfig("test-cluster", logging_enabled=False)
        checks = self.checker.check_eks_security(cfg)
        eks003 = [c for c in checks if c.check_id == "EKS-003"]
        assert eks003[0].level == ComplianceLevel.WARN


class TestRunAllChecks:
    def test_run_all_returns_results(self):
        checker = SecurityChecker()
        results = checker.run_all_checks(
            iam_configs=[IAMPolicyConfig("pol1")],
            s3_configs=[S3BucketSecurityConfig("bucket1")],
            network_configs=[NetworkConfig("vpc-1", has_flow_logs=True, has_private_subnets=True)],
            eks_configs=[EKSSecurityConfig("cluster1")],
        )
        assert len(results) > 0

    def test_summary_structure(self):
        checker = SecurityChecker()
        checker.run_all_checks(
            iam_configs=[IAMPolicyConfig("pol1", has_wildcard_resource=True)],
            s3_configs=[S3BucketSecurityConfig("bucket1", encryption_enabled=False)],
        )
        summary = checker.get_summary()
        assert "total_checks" in summary
        assert "passed" in summary
        assert "failures" in summary
        assert "compliance_score" in summary
        assert summary["failures"] >= 2

    def test_empty_input_returns_empty(self):
        checker = SecurityChecker()
        results = checker.run_all_checks()
        assert results == []

    def test_compliance_score_perfect(self):
        checker = SecurityChecker()
        checker.run_all_checks(
            iam_configs=[IAMPolicyConfig("good",
                                         has_wildcard_resource=False,
                                         has_wildcard_action=False,
                                         enforces_mfa=True)],
        )
        summary = checker.get_summary()
        assert summary["compliance_score"] == 100.0
