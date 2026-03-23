"""Tests for Terraform Module Generator."""
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.terraform_generator import (
    TerraformModuleConfig,
    VPCConfig,
    EKSConfig,
    S3Config,
    TerraformGenerator,
)


class TestVPCConfig:
    def test_default_config_valid(self):
        vpc = VPCConfig()
        issues = vpc.validate()
        assert issues == []

    def test_single_subnet_warns(self):
        vpc = VPCConfig(public_subnets=["10.0.1.0/24"], availability_zones=["eu-west-2a"])
        issues = vpc.validate()
        assert any("public subnets" in i for i in issues)

    def test_mismatched_subnets_azs(self):
        vpc = VPCConfig(
            public_subnets=["10.0.1.0/24", "10.0.2.0/24"],
            availability_zones=["eu-west-2a", "eu-west-2b", "eu-west-2c"],
        )
        issues = vpc.validate()
        assert any("match" in i.lower() for i in issues)

    def test_to_dict(self):
        vpc = VPCConfig(cidr_block="10.1.0.0/16")
        d = vpc.to_dict()
        assert d["cidr_block"] == "10.1.0.0/16"
        assert "public_subnets" in d
        assert "private_subnets" in d


class TestEKSConfig:
    def test_default_config_valid(self):
        eks = EKSConfig()
        assert eks.validate() == []

    def test_min_exceeds_desired(self):
        eks = EKSConfig(node_min_count=5, node_desired_count=2)
        issues = eks.validate()
        assert any("min_count" in i for i in issues)

    def test_desired_exceeds_max(self):
        eks = EKSConfig(node_desired_count=10, node_max_count=5)
        issues = eks.validate()
        assert any("desired_count" in i for i in issues)

    def test_zero_min_count(self):
        eks = EKSConfig(node_min_count=0)
        issues = eks.validate()
        assert any("at least 1" in i for i in issues)


class TestS3Config:
    def test_default_config_valid(self):
        s3 = S3Config()
        assert s3.validate() == []

    def test_no_encryption_warns(self):
        s3 = S3Config(enable_encryption=False)
        issues = s3.validate()
        assert any("Encryption" in i for i in issues)

    def test_public_access_warns(self):
        s3 = S3Config(block_public_access=False)
        issues = s3.validate()
        assert any("Public" in i for i in issues)

    def test_no_versioning_warns(self):
        s3 = S3Config(enable_versioning=False)
        issues = s3.validate()
        assert any("Versioning" in i for i in issues)


class TestTerraformModuleConfig:
    def test_to_dict(self):
        cfg = TerraformModuleConfig("myproject", "dev", region="us-east-1")
        d = cfg.to_dict()
        assert d["project_name"] == "myproject"
        assert d["environment"] == "dev"
        assert d["region"] == "us-east-1"
        assert "Project" in d["tags"]

    def test_custom_tags(self):
        cfg = TerraformModuleConfig("proj", "staging", tags={"Team": "platform"})
        assert cfg.tags["Team"] == "platform"


class TestTerraformGenerator:
    def test_generate_vpc(self):
        gen = TerraformGenerator()
        mod_cfg = TerraformModuleConfig("baringa", "dev")
        vpc_cfg = VPCConfig()
        result = gen.generate_vpc(mod_cfg, vpc_cfg)
        assert "aws_vpc" in result
        assert "baringa" in result
        assert "10.0.0.0/16" in result

    def test_generate_eks(self):
        gen = TerraformGenerator()
        mod_cfg = TerraformModuleConfig("baringa", "prod")
        eks_cfg = EKSConfig()
        result = gen.generate_eks(mod_cfg, eks_cfg)
        assert "aws_eks_cluster" in result
        assert "baringa" in result

    def test_generate_remote_state(self):
        gen = TerraformGenerator()
        mod_cfg = TerraformModuleConfig("baringa", "dev")
        result = gen.generate_remote_state(mod_cfg)
        assert "s3" in result
        assert "baringa-dev-tfstate" in result
        assert "dynamodb_table" in result

    def test_generate_provider(self):
        gen = TerraformGenerator()
        mod_cfg = TerraformModuleConfig("baringa", "prod", region="eu-west-2")
        result = gen.generate_provider(mod_cfg)
        assert "hashicorp/aws" in result
        assert "eu-west-2" in result

    def test_validate_all_no_issues(self):
        gen = TerraformGenerator()
        mod_cfg = TerraformModuleConfig("baringa", "dev")
        issues = gen.validate_all(mod_cfg, VPCConfig(), EKSConfig(), S3Config())
        assert issues == {}

    def test_validate_all_with_issues(self):
        gen = TerraformGenerator()
        mod_cfg = TerraformModuleConfig("baringa", "dev")
        bad_eks = EKSConfig(node_min_count=10, node_desired_count=2)
        issues = gen.validate_all(mod_cfg, eks_config=bad_eks)
        assert "eks" in issues
