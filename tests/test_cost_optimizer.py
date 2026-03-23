"""Tests for Cloud Cost Optimizer."""
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.cost_optimizer import (
    CostOptimizer,
    ResourceUsage,
    ResourceType,
    Severity,
    Recommendation,
)


def make_ec2(resource_id="i-abc123", avg_cpu=50.0, monthly_cost=100.0,
             instance_type="t3.large", tags=None, is_running=True):
    if tags is None:
        tags = {"Project": "baringa", "Environment": "dev"}
    return ResourceUsage(
        resource_id=resource_id,
        resource_type=ResourceType.EC2,
        region="eu-west-2",
        avg_cpu_percent=avg_cpu,
        monthly_cost_usd=monthly_cost,
        instance_type=instance_type,
        tags=tags,
        is_running=is_running,
    )


def make_s3(resource_id="my-bucket", monthly_cost=50.0, last_accessed_days=30, tags=None):
    if tags is None:
        tags = {"Project": "baringa", "Environment": "dev"}
    return ResourceUsage(
        resource_id=resource_id,
        resource_type=ResourceType.S3,
        region="eu-west-2",
        monthly_cost_usd=monthly_cost,
        last_accessed_days=last_accessed_days,
        tags=tags,
    )


class TestCostOptimizer:
    def setup_method(self):
        self.optimizer = CostOptimizer()

    def test_idle_ec2_detected(self):
        resource = make_ec2(avg_cpu=2.0)
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "idle_resource" in categories

    def test_idle_ec2_savings(self):
        resource = make_ec2(avg_cpu=2.0, monthly_cost=200.0)
        recs = self.optimizer.analyze_resource(resource)
        idle_recs = [r for r in recs if r.category == "idle_resource"]
        assert idle_recs[0].estimated_monthly_savings_usd == pytest.approx(190.0)

    def test_right_sizing_detected(self):
        resource = make_ec2(avg_cpu=15.0, instance_type="t3.large")
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "right_sizing" in categories

    def test_right_sizing_recommends_downgrade(self):
        resource = make_ec2(avg_cpu=15.0, instance_type="t3.large", monthly_cost=100.0)
        recs = self.optimizer.analyze_resource(resource)
        rs_recs = [r for r in recs if r.category == "right_sizing"]
        assert rs_recs[0].recommended_config == "t3.medium"
        assert rs_recs[0].estimated_monthly_savings_usd == pytest.approx(50.0)

    def test_ri_opportunity_detected(self):
        resource = make_ec2(avg_cpu=60.0)
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "reserved_instance" in categories

    def test_untagged_resource_detected(self):
        resource = make_ec2(avg_cpu=60.0, tags={})
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "tagging_compliance" in categories

    def test_properly_tagged_no_tagging_rec(self):
        resource = make_ec2(avg_cpu=60.0, tags={"Project": "x", "Environment": "dev"})
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "tagging_compliance" not in categories

    def test_old_s3_bucket_detected(self):
        resource = make_s3(last_accessed_days=120)
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "storage_optimization" in categories

    def test_recent_s3_no_storage_rec(self):
        resource = make_s3(last_accessed_days=10)
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "storage_optimization" not in categories

    def test_analyze_fleet(self):
        fleet = [
            make_ec2("i-1", avg_cpu=2.0, monthly_cost=100),
            make_ec2("i-2", avg_cpu=60.0, monthly_cost=200),
            make_s3("bucket-1", last_accessed_days=120, monthly_cost=50),
        ]
        recs = self.optimizer.analyze_fleet(fleet)
        assert len(recs) >= 3

    def test_get_total_savings(self):
        fleet = [
            make_ec2("i-1", avg_cpu=2.0, monthly_cost=100),
            make_ec2("i-2", avg_cpu=15.0, instance_type="t3.large", monthly_cost=100),
        ]
        self.optimizer.analyze_fleet(fleet)
        total = self.optimizer.get_total_savings()
        assert total > 0

    def test_filter_by_severity(self):
        fleet = [
            make_ec2("i-1", avg_cpu=2.0, monthly_cost=100),
            make_ec2("i-2", avg_cpu=60.0, monthly_cost=200),
        ]
        self.optimizer.analyze_fleet(fleet)
        critical = self.optimizer.get_recommendations_by_severity(Severity.CRITICAL)
        assert all(r.severity == Severity.CRITICAL for r in critical)

    def test_generate_summary(self):
        fleet = [
            make_ec2("i-1", avg_cpu=2.0, monthly_cost=100),
            make_ec2("i-2", avg_cpu=15.0, instance_type="t3.large", monthly_cost=100),
        ]
        self.optimizer.analyze_fleet(fleet)
        summary = self.optimizer.generate_summary()
        assert "total_recommendations" in summary
        assert "total_estimated_monthly_savings_usd" in summary
        assert summary["total_recommendations"] > 0

    def test_stopped_instance_no_idle_rec(self):
        resource = make_ec2(avg_cpu=0.0, is_running=False)
        recs = self.optimizer.analyze_resource(resource)
        categories = [r.category for r in recs]
        assert "idle_resource" not in categories
