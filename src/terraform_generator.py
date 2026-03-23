"""
Terraform Module Generator

Generates production-ready Terraform configurations for AWS infrastructure
including VPC, EKS, S3, and remote state management.
"""
import os
import json
from typing import Dict, List, Optional
from jinja2 import Environment, FileSystemLoader


TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")


class TerraformModuleConfig:
    """Configuration for a Terraform module."""

    def __init__(self, project_name: str, environment: str, region: str = "eu-west-2",
                 tags: Optional[Dict[str, str]] = None):
        self.project_name = project_name
        self.environment = environment
        self.region = region
        self.tags = tags or {
            "Project": project_name,
            "Environment": environment,
            "ManagedBy": "Terraform",
        }

    def to_dict(self) -> Dict:
        return {
            "project_name": self.project_name,
            "environment": self.environment,
            "region": self.region,
            "tags": self.tags,
        }


class VPCConfig:
    """VPC configuration with sensible defaults."""

    def __init__(self, cidr_block: str = "10.0.0.0/16",
                 public_subnets: Optional[List[str]] = None,
                 private_subnets: Optional[List[str]] = None,
                 enable_nat_gateway: bool = True,
                 single_nat_gateway: bool = False,
                 availability_zones: Optional[List[str]] = None):
        self.cidr_block = cidr_block
        self.public_subnets = public_subnets or ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
        self.private_subnets = private_subnets or ["10.0.11.0/24", "10.0.12.0/24", "10.0.13.0/24"]
        self.enable_nat_gateway = enable_nat_gateway
        self.single_nat_gateway = single_nat_gateway
        self.availability_zones = availability_zones or ["eu-west-2a", "eu-west-2b", "eu-west-2c"]

    def validate(self) -> List[str]:
        """Validate VPC configuration, return list of issues."""
        issues = []
        if not self.cidr_block:
            issues.append("CIDR block is required")
        if len(self.public_subnets) < 2:
            issues.append("At least 2 public subnets recommended for HA")
        if len(self.private_subnets) < 2:
            issues.append("At least 2 private subnets recommended for HA")
        if len(self.availability_zones) < 2:
            issues.append("At least 2 availability zones recommended for HA")
        if len(self.public_subnets) != len(self.availability_zones):
            issues.append("Number of public subnets should match availability zones")
        return issues

    def to_dict(self) -> Dict:
        return {
            "cidr_block": self.cidr_block,
            "public_subnets": self.public_subnets,
            "private_subnets": self.private_subnets,
            "enable_nat_gateway": self.enable_nat_gateway,
            "single_nat_gateway": self.single_nat_gateway,
            "availability_zones": self.availability_zones,
        }


class EKSConfig:
    """EKS cluster configuration."""

    def __init__(self, cluster_version: str = "1.29",
                 node_instance_type: str = "t3.medium",
                 node_desired_count: int = 2,
                 node_min_count: int = 1,
                 node_max_count: int = 5,
                 enable_cluster_autoscaler: bool = True):
        self.cluster_version = cluster_version
        self.node_instance_type = node_instance_type
        self.node_desired_count = node_desired_count
        self.node_min_count = node_min_count
        self.node_max_count = node_max_count
        self.enable_cluster_autoscaler = enable_cluster_autoscaler

    def validate(self) -> List[str]:
        issues = []
        if self.node_min_count > self.node_desired_count:
            issues.append("min_count cannot exceed desired_count")
        if self.node_desired_count > self.node_max_count:
            issues.append("desired_count cannot exceed max_count")
        if self.node_min_count < 1:
            issues.append("min_count must be at least 1")
        return issues

    def to_dict(self) -> Dict:
        return {
            "cluster_version": self.cluster_version,
            "node_instance_type": self.node_instance_type,
            "node_desired_count": self.node_desired_count,
            "node_min_count": self.node_min_count,
            "node_max_count": self.node_max_count,
            "enable_cluster_autoscaler": self.enable_cluster_autoscaler,
        }


class S3Config:
    """S3 bucket configuration with security defaults."""

    def __init__(self, bucket_suffix: str = "data",
                 enable_versioning: bool = True,
                 enable_encryption: bool = True,
                 lifecycle_days: int = 90,
                 block_public_access: bool = True):
        self.bucket_suffix = bucket_suffix
        self.enable_versioning = enable_versioning
        self.enable_encryption = enable_encryption
        self.lifecycle_days = lifecycle_days
        self.block_public_access = block_public_access

    def validate(self) -> List[str]:
        issues = []
        if not self.enable_encryption:
            issues.append("SECURITY: Encryption should be enabled")
        if not self.block_public_access:
            issues.append("SECURITY: Public access should be blocked")
        if not self.enable_versioning:
            issues.append("WARNING: Versioning recommended for data protection")
        return issues

    def to_dict(self) -> Dict:
        return {
            "bucket_suffix": self.bucket_suffix,
            "enable_versioning": self.enable_versioning,
            "enable_encryption": self.enable_encryption,
            "lifecycle_days": self.lifecycle_days,
            "block_public_access": self.block_public_access,
        }


class TerraformGenerator:
    """Generates Terraform configurations from templates."""

    def __init__(self, templates_dir: str = TEMPLATES_DIR):
        self.templates_dir = templates_dir
        self._env = None

    @property
    def env(self) -> Environment:
        if self._env is None:
            self._env = Environment(
                loader=FileSystemLoader(self.templates_dir),
                trim_blocks=True,
                lstrip_blocks=True,
            )
        return self._env

    def generate_vpc(self, module_config: TerraformModuleConfig,
                     vpc_config: VPCConfig) -> str:
        """Generate VPC Terraform configuration."""
        template = self.env.get_template("vpc.tf.j2")
        context = {**module_config.to_dict(), "vpc": vpc_config.to_dict()}
        return template.render(context)

    def generate_eks(self, module_config: TerraformModuleConfig,
                     eks_config: EKSConfig) -> str:
        """Generate EKS Terraform configuration."""
        template = self.env.get_template("eks.tf.j2")
        context = {**module_config.to_dict(), "eks": eks_config.to_dict()}
        return template.render(context)

    def generate_remote_state(self, module_config: TerraformModuleConfig) -> str:
        """Generate remote state backend configuration."""
        return f'''terraform {{
  backend "s3" {{
    bucket         = "{module_config.project_name}-{module_config.environment}-tfstate"
    key            = "infrastructure/terraform.tfstate"
    region         = "{module_config.region}"
    dynamodb_table = "{module_config.project_name}-{module_config.environment}-tflock"
    encrypt        = true
  }}
}}
'''

    def generate_provider(self, module_config: TerraformModuleConfig) -> str:
        """Generate AWS provider configuration."""
        tags_str = "\n".join(
            f'    {k} = "{v}"' for k, v in module_config.tags.items()
        )
        return f'''terraform {{
  required_version = ">= 1.5.0"
  required_providers {{
    aws = {{
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }}
  }}
}}

provider "aws" {{
  region = "{module_config.region}"

  default_tags {{
    tags = {{
{tags_str}
    }}
  }}
}}
'''

    def validate_all(self, module_config: TerraformModuleConfig,
                     vpc_config: Optional[VPCConfig] = None,
                     eks_config: Optional[EKSConfig] = None,
                     s3_config: Optional[S3Config] = None) -> Dict[str, List[str]]:
        """Validate all configurations and return issues by component."""
        issues = {}
        if vpc_config:
            vpc_issues = vpc_config.validate()
            if vpc_issues:
                issues["vpc"] = vpc_issues
        if eks_config:
            eks_issues = eks_config.validate()
            if eks_issues:
                issues["eks"] = eks_issues
        if s3_config:
            s3_issues = s3_config.validate()
            if s3_issues:
                issues["s3"] = s3_issues
        return issues
