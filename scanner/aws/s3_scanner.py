"""
S3 bucket security scanner.
"""

from typing import List
import boto3
from ..models.finding import Finding, Severity
from .client import AWSClient


class S3Scanner:
    """
    Scanner for S3 bucket security issues.
    """
    
    def __init__(self, aws_client: AWSClient):
        """
        Initialize S3 scanner.
        
        Args:
            aws_client: Configured AWSClient instance
        """
        self.aws_client = aws_client
        self.s3_client = aws_client.get_client('s3')
        self.region = aws_client.region
    
    def scan(self) -> List[Finding]:
        """
        Run all S3 security checks.
        
        Returns:
            List of findings
        """
        findings = []
        
        # Get all buckets
        try:
            buckets = self.s3_client.list_buckets()['Buckets']
            print(f"Found {len(buckets)} S3 buckets to scan...")
            
            for bucket in buckets:
                bucket_name = bucket['Name']
                
                # Run individual checks
                findings.extend(self._check_public_access(bucket_name))
                findings.extend(self._check_encryption(bucket_name))
                findings.extend(self._check_versioning(bucket_name))
                findings.extend(self._check_logging(bucket_name))
                
        except Exception as e:
            print(f"Error scanning S3 buckets: {str(e)}")
        
        return findings
    
    def _check_public_access(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has public access enabled."""
        findings = []
        
        try:
            # Check public access block configuration
            public_access = self.s3_client.get_public_access_block(
                Bucket=bucket_name
            )['PublicAccessBlockConfiguration']
            
            # If any public access setting is False, it's a finding
            if not all([
                public_access.get('BlockPublicAcls', False),
                public_access.get('IgnorePublicAcls', False),
                public_access.get('BlockPublicPolicy', False),
                public_access.get('RestrictPublicBuckets', False)
            ]):
                findings.append(Finding(
                    title="S3 Bucket Allows Public Access",
                    description=f"Bucket '{bucket_name}' does not have all public access blocks enabled",
                    severity=Severity.HIGH,
                    resource_type="s3-bucket",
                    resource_id=bucket_name,
                    region=self.region,
                    recommendation="Enable all public access block settings unless public access is explicitly required",
                    remediation="AWS Console: S3 > Bucket > Permissions > Block public access > Edit > Enable all settings",
                    compliance_frameworks=['CIS AWS 2.1.5'],
                    raw_data={'public_access_config': public_access}
                ))
                
        except self.s3_client.exceptions.NoSuchPublicAccessBlockConfiguration:
            # No public access block configured at all
            findings.append(Finding(
                title="S3 Bucket Missing Public Access Block",
                description=f"Bucket '{bucket_name}' has no public access block configuration",
                severity=Severity.CRITICAL,
                resource_type="s3-bucket",
                resource_id=bucket_name,
                region=self.region,
                recommendation="Configure public access block settings to prevent accidental public exposure",
                remediation="AWS Console: S3 > Bucket > Permissions > Block public access > Edit > Enable all settings",
                compliance_frameworks=['CIS AWS 2.1.5']
            ))
        except Exception as e:
            # Might not have permission or bucket in different region
            pass
        
        return findings
    
    def _check_encryption(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has KMS encryption enabled (SSE-S3/AES-256 flagged as suboptimal)."""
        findings = []

        try:
            encryption = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            rules = encryption.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
            for rule in rules:
                algorithm = rule.get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm', '')
                if algorithm == 'AES256':
                    findings.append(Finding(
                        title="S3 Bucket Using SSE-S3 Encryption (KMS Recommended)",
                        description=f"Bucket '{bucket_name}' uses SSE-S3 (AES-256). KMS provides key rotation, CloudTrail audit logs, and granular access control.",
                        severity=Severity.MEDIUM,
                        resource_type="s3-bucket",
                        resource_id=bucket_name,
                        region=self.region,
                        recommendation="Upgrade to SSE-KMS for enhanced key management and audit trails",
                        remediation="AWS Console: S3 > Bucket > Properties > Default encryption > Edit > AWS Key Management Service key (SSE-KMS)",
                        compliance_frameworks=['CIS AWS 2.1.1'],
                        raw_data={'encryption_algorithm': algorithm}
                    ))

        except self.s3_client.exceptions.ServerSideEncryptionConfigurationNotFoundError:
            findings.append(Finding(
                title="S3 Bucket Encryption Not Enabled",
                description=f"Bucket '{bucket_name}' does not have default encryption enabled",
                severity=Severity.HIGH,
                resource_type="s3-bucket",
                resource_id=bucket_name,
                region=self.region,
                recommendation="Enable default encryption with SSE-KMS",
                remediation="AWS Console: S3 > Bucket > Properties > Default encryption > Edit > Enable",
                compliance_frameworks=['CIS AWS 2.1.1']
            ))
        except Exception:
            pass

        return findings
    
    def _check_versioning(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has versioning enabled."""
        findings = []
        
        try:
            versioning = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            
            if versioning.get('Status') != 'Enabled':
                findings.append(Finding(
                    title="S3 Bucket Versioning Not Enabled",
                    description=f"Bucket '{bucket_name}' does not have versioning enabled",
                    severity=Severity.MEDIUM,
                    resource_type="s3-bucket",
                    resource_id=bucket_name,
                    region=self.region,
                    recommendation="Enable versioning to protect against accidental deletion and enable point-in-time recovery",
                    remediation="AWS Console: S3 > Bucket > Properties > Bucket Versioning > Edit > Enable",
                    compliance_frameworks=['CIS AWS 2.1.3'],
                    raw_data={'versioning_status': versioning.get('Status', 'Disabled')}
                ))
        except Exception as e:
            pass
        
        return findings
    
    def _check_logging(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has access logging enabled."""
        findings = []
        
        try:
            logging = self.s3_client.get_bucket_logging(Bucket=bucket_name)
            
            if 'LoggingEnabled' not in logging:
                findings.append(Finding(
                    title="S3 Bucket Access Logging Not Enabled",
                    description=f"Bucket '{bucket_name}' does not have access logging enabled",
                    severity=Severity.LOW,
                    resource_type="s3-bucket",
                    resource_id=bucket_name,
                    region=self.region,
                    recommendation="Enable access logging for audit trail and security analysis",
                    remediation="AWS Console: S3 > Bucket > Properties > Server access logging > Edit > Enable",
                    compliance_frameworks=['CIS AWS 2.1.4']
                ))
        except Exception as e:
            pass
        
        return findings
