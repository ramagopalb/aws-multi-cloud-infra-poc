"""
Cloud Cost Optimizer

Analyzes AWS resource usage and generates cost optimization recommendations
including right-sizing, reserved instances, and unused resource cleanup.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from enum import Enum


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ResourceType(Enum):
    EC2 = "ec2"
    RDS = "rds"
    S3 = "s3"
    EBS = "ebs"
    ELB = "elb"
    NAT_GATEWAY = "nat_gateway"
    EKS = "eks"


@dataclass
class ResourceUsage:
    """Represents usage metrics for a cloud resource."""
    resource_id: str
    resource_type: ResourceType
    region: str
    avg_cpu_percent: float = 0.0
    avg_memory_percent: float = 0.0
    avg_network_mbps: float = 0.0
    monthly_cost_usd: float = 0.0
    instance_type: str = ""
    tags: Dict[str, str] = field(default_factory=dict)
    is_running: bool = True
    last_accessed_days: int = 0


@dataclass
class Recommendation:
    """A cost optimization recommendation."""
    resource_id: str
    resource_type: ResourceType
    category: str
    severity: Severity
    description: str
    estimated_monthly_savings_usd: float
    action: str
    current_config: str = ""
    recommended_config: str = ""


# Right-sizing thresholds
RIGHTSIZING_RULES = {
    "underutilized_cpu": {"threshold": 20.0, "severity": Severity.HIGH},
    "underutilized_memory": {"threshold": 20.0, "severity": Severity.MEDIUM},
    "idle_resource": {"threshold": 5.0, "severity": Severity.CRITICAL},
}

# Instance downgrade mapping (simplified)
INSTANCE_DOWNGRADES = {
    "t3.xlarge": ("t3.large", 0.50),
    "t3.large": ("t3.medium", 0.50),
    "t3.medium": ("t3.small", 0.50),
    "m5.xlarge": ("m5.large", 0.50),
    "m5.large": ("t3.large", 0.40),
    "r5.xlarge": ("r5.large", 0.50),
    "c5.xlarge": ("c5.large", 0.50),
}

# Reserved instance savings estimate
RI_SAVINGS_PERCENT = 0.35


class CostOptimizer:
    """Analyzes cloud resources and generates cost optimization recommendations."""

    def __init__(self):
        self.recommendations: List[Recommendation] = []

    def analyze_resource(self, resource: ResourceUsage) -> List[Recommendation]:
        """Analyze a single resource and return recommendations."""
        recs = []

        # Check for idle resources
        if (resource.is_running and
                resource.avg_cpu_percent < RIGHTSIZING_RULES["idle_resource"]["threshold"] and
                resource.resource_type == ResourceType.EC2):
            recs.append(Recommendation(
                resource_id=resource.resource_id,
                resource_type=resource.resource_type,
                category="idle_resource",
                severity=Severity.CRITICAL,
                description=f"EC2 instance {resource.resource_id} has <5% CPU utilization. Consider terminating.",
                estimated_monthly_savings_usd=resource.monthly_cost_usd * 0.95,
                action="terminate_or_stop",
                current_config=resource.instance_type,
                recommended_config="terminated",
            ))

        # Check for right-sizing opportunities
        elif (resource.is_running and
              resource.avg_cpu_percent < RIGHTSIZING_RULES["underutilized_cpu"]["threshold"] and
              resource.resource_type == ResourceType.EC2 and
              resource.instance_type in INSTANCE_DOWNGRADES):
            target, savings_pct = INSTANCE_DOWNGRADES[resource.instance_type]
            recs.append(Recommendation(
                resource_id=resource.resource_id,
                resource_type=resource.resource_type,
                category="right_sizing",
                severity=Severity.HIGH,
                description=f"Instance {resource.resource_id} avg CPU {resource.avg_cpu_percent:.1f}%. Downgrade {resource.instance_type} -> {target}.",
                estimated_monthly_savings_usd=resource.monthly_cost_usd * savings_pct,
                action="resize_instance",
                current_config=resource.instance_type,
                recommended_config=target,
            ))

        # Check for untagged resources
        if not resource.tags.get("Project") or not resource.tags.get("Environment"):
            recs.append(Recommendation(
                resource_id=resource.resource_id,
                resource_type=resource.resource_type,
                category="tagging_compliance",
                severity=Severity.LOW,
                description=f"Resource {resource.resource_id} missing required tags (Project, Environment).",
                estimated_monthly_savings_usd=0.0,
                action="add_tags",
                current_config=str(resource.tags),
                recommended_config="Add Project + Environment tags",
            ))

        # Check for RI opportunity on stable workloads
        if (resource.is_running and
                resource.avg_cpu_percent >= 40.0 and
                resource.resource_type == ResourceType.EC2):
            recs.append(Recommendation(
                resource_id=resource.resource_id,
                resource_type=resource.resource_type,
                category="reserved_instance",
                severity=Severity.MEDIUM,
                description=f"Instance {resource.resource_id} has steady usage ({resource.avg_cpu_percent:.1f}% CPU). Consider Reserved Instance.",
                estimated_monthly_savings_usd=resource.monthly_cost_usd * RI_SAVINGS_PERCENT,
                action="purchase_ri",
                current_config="on-demand",
                recommended_config="1yr-standard-ri",
            ))

        # Check for old S3 data
        if (resource.resource_type == ResourceType.S3 and
                resource.last_accessed_days > 90):
            recs.append(Recommendation(
                resource_id=resource.resource_id,
                resource_type=resource.resource_type,
                category="storage_optimization",
                severity=Severity.MEDIUM,
                description=f"S3 bucket {resource.resource_id} not accessed for {resource.last_accessed_days} days. Consider Glacier or deletion.",
                estimated_monthly_savings_usd=resource.monthly_cost_usd * 0.70,
                action="lifecycle_policy",
                current_config="S3 Standard",
                recommended_config="S3 Glacier / lifecycle rule",
            ))

        return recs

    def analyze_fleet(self, resources: List[ResourceUsage]) -> List[Recommendation]:
        """Analyze a fleet of resources and return all recommendations."""
        self.recommendations = []
        for resource in resources:
            recs = self.analyze_resource(resource)
            self.recommendations.extend(recs)
        return self.recommendations

    def get_total_savings(self) -> float:
        """Return total estimated monthly savings from all recommendations."""
        return sum(r.estimated_monthly_savings_usd for r in self.recommendations)

    def get_recommendations_by_severity(self, severity: Severity) -> List[Recommendation]:
        """Filter recommendations by severity level."""
        return [r for r in self.recommendations if r.severity == severity]

    def get_recommendations_by_category(self, category: str) -> List[Recommendation]:
        """Filter recommendations by category."""
        return [r for r in self.recommendations if r.category == category]

    def generate_summary(self) -> Dict:
        """Generate a summary report of all recommendations."""
        return {
            "total_recommendations": len(self.recommendations),
            "total_estimated_monthly_savings_usd": round(self.get_total_savings(), 2),
            "by_severity": {
                s.value: len(self.get_recommendations_by_severity(s))
                for s in Severity
            },
            "by_category": {
                cat: len(self.get_recommendations_by_category(cat))
                for cat in set(r.category for r in self.recommendations)
            },
        }
