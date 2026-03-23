"""Tests for CI/CD Pipeline Generator."""
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.pipeline_generator import PipelineConfig, PipelineGenerator


class TestPipelineConfig:
    def test_default_config_valid(self):
        cfg = PipelineConfig("baringa-infra")
        assert cfg.validate() == []

    def test_empty_name_fails(self):
        cfg = PipelineConfig("")
        issues = cfg.validate()
        assert any("name" in i.lower() for i in issues)

    def test_prod_without_security_warns(self):
        cfg = PipelineConfig("proj", environments=["dev", "prod"],
                             enable_security_scan=False)
        issues = cfg.validate()
        assert any("security" in i.lower() for i in issues)

    def test_no_environments_fails(self):
        cfg = PipelineConfig("proj", environments=[])
        issues = cfg.validate()
        assert len(issues) > 0

    def test_default_environments(self):
        cfg = PipelineConfig("proj")
        assert cfg.environments == ["dev", "staging", "prod"]


class TestPipelineGenerator:
    def setup_method(self):
        self.gen = PipelineGenerator()
        self.config = PipelineConfig("baringa-infra")

    def test_generate_terraform_plan_steps(self):
        steps = self.gen.generate_terraform_plan_steps(self.config, "dev")
        assert len(steps) >= 4
        step_names = [s["name"] for s in steps]
        assert "Terraform Init" in step_names
        assert "Terraform Plan" in step_names
        assert "Terraform Validate" in step_names

    def test_generate_security_scan_steps(self):
        steps = self.gen.generate_security_scan_steps()
        assert len(steps) == 2
        step_names = [s["name"] for s in steps]
        assert any("tfsec" in n.lower() for n in step_names)
        assert any("checkov" in n.lower() for n in step_names)

    def test_generate_cost_check_steps(self):
        steps = self.gen.generate_cost_check_steps()
        assert len(steps) >= 1
        assert any("infracost" in s.get("name", "").lower() or
                    "infracost" in s.get("run", "").lower()
                    for s in steps)

    def test_generate_workflow_structure(self):
        workflow = self.gen.generate_workflow(self.config)
        assert "name" in workflow
        assert "on" in workflow
        assert "jobs" in workflow
        assert "validate" in workflow["jobs"]

    def test_workflow_has_security_scan(self):
        workflow = self.gen.generate_workflow(self.config)
        assert "security-scan" in workflow["jobs"]

    def test_workflow_without_security_scan(self):
        cfg = PipelineConfig("proj", enable_security_scan=False)
        workflow = self.gen.generate_workflow(cfg)
        assert "security-scan" not in workflow["jobs"]

    def test_workflow_has_per_env_jobs(self):
        workflow = self.gen.generate_workflow(self.config)
        for env in ["dev", "staging", "prod"]:
            assert f"plan-{env}" in workflow["jobs"]
            assert f"apply-{env}" in workflow["jobs"]

    def test_prod_apply_has_environment(self):
        workflow = self.gen.generate_workflow(self.config)
        assert workflow["jobs"]["apply-prod"].get("environment") == "production"

    def test_render_workflow_yaml(self):
        yaml_str = self.gen.render_workflow_yaml(self.config)
        assert "baringa-infra" in yaml_str
        assert "terraform" in yaml_str.lower()

    def test_apply_steps_structure(self):
        steps = self.gen.generate_apply_steps(self.config, "staging")
        step_names = [s["name"] for s in steps]
        assert "Terraform Apply" in step_names
        assert "Terraform Init" in step_names
