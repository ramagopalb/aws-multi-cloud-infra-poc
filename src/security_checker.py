"""
Security Compliance Checker

Validates AWS infrastructure configurations against security best practices
including IAM policies, encryption, network segmentation, and logging.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from enum import Enum


class ComplianceLevel(Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"


class CheckCategory(Enum):
    IAM = "iam"
    ENCRYPTION = "encryption"
    NETWORK = "network"
    LOGGING = "logging"
    ACCESS_CONTROL = "access_control"


@dataclass
class ComplianceCheck:
    """A single compliance check result."""
    check_id: str
    category: CheckCategory
    description: str
    level: ComplianceLevel
    resource_id: str = ""
    details: str = ""
    remediation: str = ""


@dataclass
class IAMPolicyConfig:
    """IAM policy configuration for validation."""
    policy_name: str
    has_wildcard_resource: bool = False
    has_wildcard_action: bool = False
    enforces_mfa: bool = False
    max_session_duration_hours: int = 12
    allows_root_access: bool = False
    has_condition_keys: bool = False


@dataclass
class S3BucketSecurityConfig:
    """S3 bucket security configuration."""
    bucket_name: str
    encryption_enabled: bool = True
    encryption_type: str = "AES256"  # AES256 or aws:kms
    public_access_blocked: bool = True
    versioning_enabled: bool = True
    logging_enabled: bool = False
    lifecycle_policy: bool = False


@dataclass
class NetworkConfig:
    """Network security configuration."""
    vpc_id: str
    has_flow_logs: bool = False
    has_network_acls: bool = True
    security_groups_restrict_ingress: bool = True
    has_private_subnets: bool = True
    nat_gateway_for_private: bool = True
    allows_ssh_from_anywhere: bool = False
    allows_rdp_from_anywhere: bool = False


@dataclass
class EKSSecurityConfig:
    """EKS cluster security configuration."""
    cluster_name: str
    private_endpoint: bool = True
    public_endpoint: bool = False
    secrets_encryption: bool = True
    logging_enabled: bool = True
    network_policy_enabled: bool = False
    pod_security_standards: bool = False


class SecurityChecker:
    """Validates infrastructure against security compliance rules."""

    def __init__(self):
        self.results: List[ComplianceCheck] = []

    def check_iam_policy(self, config: IAMPolicyConfig) -> List[ComplianceCheck]:
        """Validate IAM policy configuration."""
        checks = []

        # Wildcard resource check
        if config.has_wildcard_resource:
            checks.append(ComplianceCheck(
                check_id="IAM-001",
                category=CheckCategory.IAM,
                description="IAM policy uses wildcard (*) resource",
                level=ComplianceLevel.FAIL,
                resource_id=config.policy_name,
                details="Wildcard resources grant overly broad permissions",
                remediation="Scope resource ARNs to specific resources",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="IAM-001",
                category=CheckCategory.IAM,
                description="IAM policy uses scoped resources",
                level=ComplianceLevel.PASS,
                resource_id=config.policy_name,
            ))

        # Wildcard action check
        if config.has_wildcard_action:
            checks.append(ComplianceCheck(
                check_id="IAM-002",
                category=CheckCategory.IAM,
                description="IAM policy uses wildcard (*) actions",
                level=ComplianceLevel.FAIL,
                resource_id=config.policy_name,
                details="Wildcard actions violate least-privilege principle",
                remediation="Specify only required actions",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="IAM-002",
                category=CheckCategory.IAM,
                description="IAM policy uses specific actions",
                level=ComplianceLevel.PASS,
                resource_id=config.policy_name,
            ))

        # MFA enforcement
        if not config.enforces_mfa:
            checks.append(ComplianceCheck(
                check_id="IAM-003",
                category=CheckCategory.IAM,
                description="IAM policy does not enforce MFA",
                level=ComplianceLevel.WARN,
                resource_id=config.policy_name,
                details="MFA should be required for sensitive operations",
                remediation="Add aws:MultiFactorAuthPresent condition key",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="IAM-003",
                category=CheckCategory.IAM,
                description="IAM policy enforces MFA",
                level=ComplianceLevel.PASS,
                resource_id=config.policy_name,
            ))

        # Root access check
        if config.allows_root_access:
            checks.append(ComplianceCheck(
                check_id="IAM-004",
                category=CheckCategory.IAM,
                description="Policy allows root account access",
                level=ComplianceLevel.FAIL,
                resource_id=config.policy_name,
                details="Root account should not be used for regular operations",
                remediation="Remove root account from policy principals",
            ))

        return checks

    def check_s3_security(self, config: S3BucketSecurityConfig) -> List[ComplianceCheck]:
        """Validate S3 bucket security."""
        checks = []

        if not config.encryption_enabled:
            checks.append(ComplianceCheck(
                check_id="S3-001",
                category=CheckCategory.ENCRYPTION,
                description="S3 bucket encryption is disabled",
                level=ComplianceLevel.FAIL,
                resource_id=config.bucket_name,
                remediation="Enable server-side encryption (SSE-S3 or SSE-KMS)",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="S3-001",
                category=CheckCategory.ENCRYPTION,
                description=f"S3 bucket encryption enabled ({config.encryption_type})",
                level=ComplianceLevel.PASS,
                resource_id=config.bucket_name,
            ))

        if not config.public_access_blocked:
            checks.append(ComplianceCheck(
                check_id="S3-002",
                category=CheckCategory.ACCESS_CONTROL,
                description="S3 bucket public access is not blocked",
                level=ComplianceLevel.FAIL,
                resource_id=config.bucket_name,
                remediation="Enable S3 Block Public Access settings",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="S3-002",
                category=CheckCategory.ACCESS_CONTROL,
                description="S3 bucket public access is blocked",
                level=ComplianceLevel.PASS,
                resource_id=config.bucket_name,
            ))

        if not config.logging_enabled:
            checks.append(ComplianceCheck(
                check_id="S3-003",
                category=CheckCategory.LOGGING,
                description="S3 bucket access logging is disabled",
                level=ComplianceLevel.WARN,
                resource_id=config.bucket_name,
                remediation="Enable S3 server access logging",
            ))

        return checks

    def check_network_security(self, config: NetworkConfig) -> List[ComplianceCheck]:
        """Validate network security configuration."""
        checks = []

        if not config.has_flow_logs:
            checks.append(ComplianceCheck(
                check_id="NET-001",
                category=CheckCategory.LOGGING,
                description="VPC flow logs are not enabled",
                level=ComplianceLevel.FAIL,
                resource_id=config.vpc_id,
                remediation="Enable VPC flow logs for traffic analysis",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="NET-001",
                category=CheckCategory.LOGGING,
                description="VPC flow logs are enabled",
                level=ComplianceLevel.PASS,
                resource_id=config.vpc_id,
            ))

        if config.allows_ssh_from_anywhere:
            checks.append(ComplianceCheck(
                check_id="NET-002",
                category=CheckCategory.NETWORK,
                description="SSH access allowed from 0.0.0.0/0",
                level=ComplianceLevel.FAIL,
                resource_id=config.vpc_id,
                remediation="Restrict SSH to known IP ranges or use SSM Session Manager",
            ))

        if not config.has_private_subnets:
            checks.append(ComplianceCheck(
                check_id="NET-003",
                category=CheckCategory.NETWORK,
                description="No private subnets configured",
                level=ComplianceLevel.FAIL,
                resource_id=config.vpc_id,
                remediation="Create private subnets for backend workloads",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="NET-003",
                category=CheckCategory.NETWORK,
                description="Private subnets configured",
                level=ComplianceLevel.PASS,
                resource_id=config.vpc_id,
            ))

        return checks

    def check_eks_security(self, config: EKSSecurityConfig) -> List[ComplianceCheck]:
        """Validate EKS cluster security."""
        checks = []

        if config.public_endpoint and not config.private_endpoint:
            checks.append(ComplianceCheck(
                check_id="EKS-001",
                category=CheckCategory.NETWORK,
                description="EKS cluster has only public endpoint",
                level=ComplianceLevel.FAIL,
                resource_id=config.cluster_name,
                remediation="Enable private endpoint and restrict public access",
            ))
        elif config.private_endpoint:
            checks.append(ComplianceCheck(
                check_id="EKS-001",
                category=CheckCategory.NETWORK,
                description="EKS cluster has private endpoint enabled",
                level=ComplianceLevel.PASS,
                resource_id=config.cluster_name,
            ))

        if not config.secrets_encryption:
            checks.append(ComplianceCheck(
                check_id="EKS-002",
                category=CheckCategory.ENCRYPTION,
                description="EKS secrets encryption is disabled",
                level=ComplianceLevel.FAIL,
                resource_id=config.cluster_name,
                remediation="Enable envelope encryption for Kubernetes secrets using KMS",
            ))
        else:
            checks.append(ComplianceCheck(
                check_id="EKS-002",
                category=CheckCategory.ENCRYPTION,
                description="EKS secrets encryption is enabled",
                level=ComplianceLevel.PASS,
                resource_id=config.cluster_name,
            ))

        if not config.logging_enabled:
            checks.append(ComplianceCheck(
                check_id="EKS-003",
                category=CheckCategory.LOGGING,
                description="EKS control plane logging is disabled",
                level=ComplianceLevel.WARN,
                resource_id=config.cluster_name,
                remediation="Enable audit, authenticator, and API server logging",
            ))

        return checks

    def run_all_checks(self, iam_configs: Optional[List[IAMPolicyConfig]] = None,
                       s3_configs: Optional[List[S3BucketSecurityConfig]] = None,
                       network_configs: Optional[List[NetworkConfig]] = None,
                       eks_configs: Optional[List[EKSSecurityConfig]] = None) -> List[ComplianceCheck]:
        """Run all security checks and return results."""
        self.results = []

        for cfg in (iam_configs or []):
            self.results.extend(self.check_iam_policy(cfg))
        for cfg in (s3_configs or []):
            self.results.extend(self.check_s3_security(cfg))
        for cfg in (network_configs or []):
            self.results.extend(self.check_network_security(cfg))
        for cfg in (eks_configs or []):
            self.results.extend(self.check_eks_security(cfg))

        return self.results

    def get_summary(self) -> Dict:
        """Generate compliance summary."""
        total = len(self.results)
        passed = len([r for r in self.results if r.level == ComplianceLevel.PASS])
        warned = len([r for r in self.results if r.level == ComplianceLevel.WARN])
        failed = len([r for r in self.results if r.level == ComplianceLevel.FAIL])

        return {
            "total_checks": total,
            "passed": passed,
            "warnings": warned,
            "failures": failed,
            "compliance_score": round((passed / total * 100) if total > 0 else 0, 1),
            "by_category": {
                cat.value: len([r for r in self.results if r.category == cat])
                for cat in CheckCategory
            },
        }
