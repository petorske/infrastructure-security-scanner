"""
AWS client wrapper for managing boto3 sessions and clients.
"""

import os
import boto3
from typing import Optional
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()


class AWSClient:
    """
    Wrapper for AWS boto3 clients with credential management.
    """
    
    def __init__(
        self,
        profile: Optional[str] = None,
        region: Optional[str] = None,
        access_key: Optional[str] = None,
        secret_key: Optional[str] = None
    ):
        """
        Initialize AWS client with credentials.
        
        Args:
            profile: AWS profile name from ~/.aws/credentials
            region: AWS region (defaults to env var or us-east-1)
            access_key: AWS access key ID (defaults to env var)
            secret_key: AWS secret access key (defaults to env var)
        """
        self.profile = profile
        self.region = region or os.getenv('AWS_DEFAULT_REGION', 'us-east-1')
        
        # Set up credentials
        if access_key and secret_key:
            self.access_key = access_key
            self.secret_key = secret_key
        else:
            self.access_key = os.getenv('AWS_ACCESS_KEY_ID')
            self.secret_key = os.getenv('AWS_SECRET_ACCESS_KEY')
        
        # Create session
        self.session = self._create_session()
        
    def _create_session(self) -> boto3.Session:
        """Create and return a boto3 session."""
        if self.profile:
            # Use named profile from ~/.aws/credentials
            return boto3.Session(
                profile_name=self.profile,
                region_name=self.region
            )
        elif self.access_key and self.secret_key:
            # Use explicit credentials
            return boto3.Session(
                aws_access_key_id=self.access_key,
                aws_secret_access_key=self.secret_key,
                region_name=self.region
            )
        else:
            # Use default credentials (env vars, instance profile, etc.)
            return boto3.Session(region_name=self.region)
    
    def get_client(self, service_name: str):
        """
        Get a boto3 client for a specific AWS service.
        
        Args:
            service_name: Name of AWS service (e.g., 's3', 'iam', 'ec2')
            
        Returns:
            boto3 client for the specified service
        """
        return self.session.client(service_name)
    
    def get_account_id(self) -> str:
        """
        Get the AWS account ID.
        
        Returns:
            AWS account ID
        """
        sts = self.get_client('sts')
        return sts.get_caller_identity()['Account']
    
    def get_caller_identity(self) -> dict:
        """
        Get information about the AWS credentials being used.
        
        Returns:
            Dictionary with UserId, Account, and Arn
        """
        sts = self.get_client('sts')
        return sts.get_caller_identity()
    
    def verify_credentials(self) -> bool:
        """
        Verify that AWS credentials are valid.
        
        Returns:
            True if credentials are valid, False otherwise
        """
        try:
            self.get_caller_identity()
            return True
        except Exception as e:
            print(f"Credential verification failed: {str(e)}")
            return False


# Convenience function for quick client creation
def get_aws_client(service_name: str, profile: Optional[str] = None) -> 'boto3.client':
    """
    Quick helper to get an AWS client.
    
    Args:
        service_name: AWS service name
        profile: Optional AWS profile name
        
    Returns:
        boto3 client
    """
    aws = AWSClient(profile=profile)
    return aws.get_client(service_name)
