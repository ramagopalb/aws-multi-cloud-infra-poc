"""
CI/CD Pipeline Generator

Generates GitHub Actions workflow configurations with Terraform stages,
security scanning, approval gates, and automated rollback.
"""
import yaml
from typing import Dict, List, Optional


class PipelineStage:
    """Represents a CI/CD pipeline stage."""

    def __init__(self, name: str, stage_type: str, environment: str = "dev",
                 needs: Optional[List[str]] = None,
                 enable_approval: bool = False):
        self.name = name
        self.stage_type = stage_type
        self.environment = environment
        self.needs = needs or []
        self.enable_approval = enable_approval

    def to_dict(self) -> Dict:
        return {
            "name": self.name,
            "stage_type": self.stage_type,
            "environment": self.environment,
            "needs": self.needs,
            "enable_approval": self.enable_approval,
        }


class PipelineConfig:
    """Configuration for a CI/CD pipeline."""

    def __init__(self, project_name: str, environments: Optional[List[str]] = None,
                 enable_security_scan: bool = True,
                 enable_cost_check: bool = True,
                 terraform_version: str = "1.7.0",
                 aws_region: str = "eu-west-2"):
        self.project_name = project_name
        self.environments = environments if environments is not None else ["dev", "staging", "prod"]
        self.enable_security_scan = enable_security_scan
        self.enable_cost_check = enable_cost_check
        self.terraform_version = terraform_version
        self.aws_region = aws_region

    def validate(self) -> List[str]:
        issues = []
        if not self.project_name:
            issues.append("Project name is required")
        if "prod" in self.environments and not self.enable_security_scan:
            issues.append("Security scanning should be enabled for production")
        if not self.environments:
            issues.append("At least one environment is required")
        return issues


class PipelineGenerator:
    """Generates GitHub Actions workflow configurations."""

    def __init__(self):
        pass

    def generate_terraform_plan_steps(self, config: PipelineConfig,
                                       environment: str) -> List[Dict]:
        """Generate Terraform plan steps for a given environment."""
        steps = [
            {
                "name": "Checkout code",
                "uses": "actions/checkout@v4",
            },
            {
                "name": "Setup Terraform",
                "uses": "hashicorp/setup-terraform@v3",
                "with": {"terraform_version": config.terraform_version},
            },
            {
                "name": "Configure AWS Credentials",
                "uses": "aws-actions/configure-aws-credentials@v4",
                "with": {
                    "role-to-assume": f"arn:aws:iam::role/{config.project_name}-{environment}-deploy",
                    "aws-region": config.aws_region,
                },
            },
            {
                "name": "Terraform Init",
                "run": f"terraform init -backend-config=environments/{environment}/backend.hcl",
                "working-directory": "infrastructure",
            },
            {
                "name": "Terraform Validate",
                "run": "terraform validate",
                "working-directory": "infrastructure",
            },
            {
                "name": "Terraform Plan",
                "run": f"terraform plan -var-file=environments/{environment}/terraform.tfvars -out=tfplan",
                "working-directory": "infrastructure",
            },
        ]
        return steps

    def generate_security_scan_steps(self) -> List[Dict]:
        """Generate security scanning steps."""
        return [
            {
                "name": "Run tfsec",
                "uses": "aquasecurity/tfsec-action@v1.0.3",
                "with": {"working_directory": "infrastructure"},
            },
            {
                "name": "Run checkov",
                "uses": "bridgecrewio/checkov-action@v12",
                "with": {
                    "directory": "infrastructure",
                    "framework": "terraform",
                    "quiet": "true",
                },
            },
        ]

    def generate_cost_check_steps(self) -> List[Dict]:
        """Generate cost estimation steps."""
        return [
            {
                "name": "Setup Infracost",
                "uses": "infracost/actions/setup@v3",
                "with": {"api-key": "${{ secrets.INFRACOST_API_KEY }}"},
            },
            {
                "name": "Run Infracost",
                "run": "infracost breakdown --path=infrastructure --format=table",
            },
        ]

    def generate_apply_steps(self, config: PipelineConfig,
                              environment: str) -> List[Dict]:
        """Generate Terraform apply steps."""
        steps = [
            {
                "name": "Checkout code",
                "uses": "actions/checkout@v4",
            },
            {
                "name": "Setup Terraform",
                "uses": "hashicorp/setup-terraform@v3",
                "with": {"terraform_version": config.terraform_version},
            },
            {
                "name": "Configure AWS Credentials",
                "uses": "aws-actions/configure-aws-credentials@v4",
                "with": {
                    "role-to-assume": f"arn:aws:iam::role/{config.project_name}-{environment}-deploy",
                    "aws-region": config.aws_region,
                },
            },
            {
                "name": "Terraform Init",
                "run": f"terraform init -backend-config=environments/{environment}/backend.hcl",
                "working-directory": "infrastructure",
            },
            {
                "name": "Terraform Apply",
                "run": "terraform apply -auto-approve tfplan",
                "working-directory": "infrastructure",
            },
        ]
        return steps

    def generate_workflow(self, config: PipelineConfig) -> Dict:
        """Generate complete GitHub Actions workflow."""
        workflow = {
            "name": f"{config.project_name} Infrastructure Pipeline",
            "on": {
                "push": {"branches": ["main"]},
                "pull_request": {"branches": ["main"]},
            },
            "permissions": {
                "id-token": "write",
                "contents": "read",
                "pull-requests": "write",
            },
            "jobs": {},
        }

        # Validate job
        validate_job = {
            "name": "Validate & Lint",
            "runs-on": "ubuntu-latest",
            "steps": [
                {"name": "Checkout", "uses": "actions/checkout@v4"},
                {
                    "name": "Setup Terraform",
                    "uses": "hashicorp/setup-terraform@v3",
                    "with": {"terraform_version": config.terraform_version},
                },
                {"name": "Terraform fmt", "run": "terraform fmt -check -recursive", "working-directory": "infrastructure"},
                {"name": "Terraform validate", "run": "terraform validate", "working-directory": "infrastructure"},
            ],
        }
        workflow["jobs"]["validate"] = validate_job

        # Security scan job
        if config.enable_security_scan:
            security_job = {
                "name": "Security Scan",
                "runs-on": "ubuntu-latest",
                "needs": ["validate"],
                "steps": [{"name": "Checkout", "uses": "actions/checkout@v4"}]
                         + self.generate_security_scan_steps(),
            }
            workflow["jobs"]["security-scan"] = security_job

        # Cost check job
        if config.enable_cost_check:
            cost_job = {
                "name": "Cost Estimation",
                "runs-on": "ubuntu-latest",
                "needs": ["validate"],
                "if": "github.event_name == 'pull_request'",
                "steps": [{"name": "Checkout", "uses": "actions/checkout@v4"}]
                         + self.generate_cost_check_steps(),
            }
            workflow["jobs"]["cost-check"] = cost_job

        # Per-environment plan + apply jobs
        for env in config.environments:
            needs = ["validate"]
            if config.enable_security_scan:
                needs.append("security-scan")

            plan_job = {
                "name": f"Plan ({env})",
                "runs-on": "ubuntu-latest",
                "needs": needs,
                "steps": self.generate_terraform_plan_steps(config, env),
            }
            workflow["jobs"][f"plan-{env}"] = plan_job

            apply_needs = [f"plan-{env}"]
            apply_job = {
                "name": f"Apply ({env})",
                "runs-on": "ubuntu-latest",
                "needs": apply_needs,
                "if": "github.ref == 'refs/heads/main' && github.event_name == 'push'",
                "steps": self.generate_apply_steps(config, env),
            }
            if env == "prod":
                apply_job["environment"] = "production"
            workflow["jobs"][f"apply-{env}"] = apply_job

        return workflow

    def render_workflow_yaml(self, config: PipelineConfig) -> str:
        """Render workflow as YAML string."""
        workflow = self.generate_workflow(config)
        return yaml.dump(workflow, default_flow_style=False, sort_keys=False)
