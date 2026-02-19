"""
Tests for S3 scanner.
"""

import pytest
from scanner.models.finding import Finding, Severity
from scanner.aws.s3_scanner import S3Scanner


def test_finding_creation():
    """Test that we can create a Finding object."""
    finding = Finding(
        title="Test Finding",
        description="This is a test",
        severity=Severity.HIGH,
        resource_type="s3-bucket",
        resource_id="test-bucket",
        region="us-east-1"
    )
    
    assert finding.title == "Test Finding"
    assert finding.severity == Severity.HIGH
    assert finding.get_severity_score() == 4


def test_finding_to_dict():
    """Test converting finding to dictionary."""
    finding = Finding(
        title="Test Finding",
        description="This is a test",
        severity=Severity.MEDIUM,
        resource_type="s3-bucket",
        resource_id="test-bucket",
        region="us-east-1"
    )
    
    result = finding.to_dict()
    
    assert result['title'] == "Test Finding"
    assert result['severity'] == "MEDIUM"
    assert result['resource_id'] == "test-bucket"

