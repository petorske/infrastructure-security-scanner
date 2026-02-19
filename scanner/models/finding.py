"""
Data models for security findings.
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any
from enum import Enum
from datetime import datetime


class Severity(Enum):
    """Severity levels for findings."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Status(Enum):
    """Status of a finding."""
    OPEN = "OPEN"
    RESOLVED = "RESOLVED"
    ACCEPTED = "ACCEPTED"


@dataclass
class Finding:
    """
    Represents a security finding from a scan.
    """
    # Core identification
    title: str
    description: str
    severity: Severity
    
    # Resource information
    resource_type: str  # e.g., 's3-bucket', 'iam-user', 'security-group'
    resource_id: str    # e.g., bucket name, user ARN, SG ID
    region: str
    
    # Additional context
    recommendation: Optional[str] = None
    remediation: Optional[str] = None
    compliance_frameworks: list = field(default_factory=list)  # e.g., ['CIS 1.2.0', 'NIST CSF']
    
    # Metadata
    status: Status = Status.OPEN
    timestamp: datetime = field(default_factory=datetime.utcnow)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        """Convert finding to dictionary for JSON export."""
        return {
            'title': self.title,
            'description': self.description,
            'severity': self.severity.value,
            'resource_type': self.resource_type,
            'resource_id': self.resource_id,
            'region': self.region,
            'recommendation': self.recommendation,
            'remediation': self.remediation,
            'compliance_frameworks': self.compliance_frameworks,
            'status': self.status.value,
            'timestamp': self.timestamp.isoformat(),
            'raw_data': self.raw_data
        }
    
    def get_severity_score(self) -> int:
        """Get numeric score for severity (higher = more severe)."""
        severity_scores = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1
        }
        return severity_scores.get(self.severity, 0)
    
    def __str__(self) -> str:
        """String representation of finding."""
        return f"[{self.severity.value}] {self.title} - {self.resource_id}"


@dataclass
class ScanResult:
    """
    Container for all findings from a scan.
    """
    account_id: str
    region: str
    scan_timestamp: datetime = field(default_factory=datetime.utcnow)
    findings: list[Finding] = field(default_factory=list)
    
    def add_finding(self, finding: Finding) -> None:
        """Add a finding to the results."""
        self.findings.append(finding)
    
    def get_findings_by_severity(self, severity: Severity) -> list[Finding]:
        """Get all findings matching a specific severity."""
        return [f for f in self.findings if f.severity == severity]
    
    def get_summary(self) -> dict:
        """Get summary statistics of findings."""
        return {
            'total': len(self.findings),
            'critical': len(self.get_findings_by_severity(Severity.CRITICAL)),
            'high': len(self.get_findings_by_severity(Severity.HIGH)),
            'medium': len(self.get_findings_by_severity(Severity.MEDIUM)),
            'low': len(self.get_findings_by_severity(Severity.LOW)),
            'info': len(self.get_findings_by_severity(Severity.INFO))
        }
    
    def to_dict(self) -> dict:
        """Convert scan result to dictionary."""
        return {
            'account_id': self.account_id,
            'region': self.region,
            'scan_timestamp': self.scan_timestamp.isoformat(),
            'summary': self.get_summary(),
            'findings': [f.to_dict() for f in self.findings]
        }
