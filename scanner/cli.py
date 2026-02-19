"""
Command-line interface for the Infrastructure Security Scanner.
"""

import sys
import io
import json
import click
from datetime import datetime

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")
from .aws.client import AWSClient
from .aws.s3_scanner import S3Scanner
from .models.finding import ScanResult


@click.group()
@click.version_option(version="0.1.0")
def cli():
    """Infrastructure Security Scanner - AWS security configuration assessment tool."""
    pass


@cli.command()
@click.option('--profile', default=None, help='AWS profile name from ~/.aws/credentials')
@click.option('--region', default=None, help='AWS region (default: us-east-1)')
@click.option('--services', default='s3', help='Comma-separated list of services to scan (default: s3)')
@click.option('--output-json', default=None, help='Save findings to a JSON file')
def scan(profile, region, services, output_json):
    """Run security scan on AWS infrastructure."""
    
    click.echo("=" * 60)
    click.echo("Infrastructure Security Scanner v0.1.0")
    click.echo("=" * 60)
    click.echo()
    
    # Initialize AWS client
    click.echo("Initializing AWS client...")
    try:
        aws_client = AWSClient(profile=profile, region=region)
        
        # Verify credentials
        if not aws_client.verify_credentials():
            click.echo("❌ Failed to verify AWS credentials", err=True)
            click.echo("Please check your .env file or AWS credentials configuration", err=True)
            return
        
        identity = aws_client.get_caller_identity()
        click.echo(f"✓ Connected to AWS Account: {identity['Account']}")
        click.echo(f"✓ Using Region: {aws_client.region}")
        click.echo(f"✓ Identity: {identity['Arn']}")
        click.echo()
        
    except Exception as e:
        click.echo(f"❌ Error connecting to AWS: {str(e)}", err=True)
        return
    
    # Initialize scan result
    scan_result = ScanResult(
        account_id=identity['Account'],
        region=aws_client.region
    )
    
    # Parse services to scan
    services_list = [s.strip().lower() for s in services.split(',')]
    
    # Run scans
    click.echo(f"Starting scan of services: {', '.join(services_list)}")
    click.echo("-" * 60)
    click.echo()
    
    if 's3' in services_list:
        click.echo("📦 Scanning S3 buckets...")
        s3_scanner = S3Scanner(aws_client)
        s3_findings = s3_scanner.scan()
        for finding in s3_findings:
            scan_result.add_finding(finding)
        click.echo(f"  Found {len(s3_findings)} S3 findings")
        click.echo()
    
    # Display results
    click.echo("=" * 60)
    click.echo("SCAN COMPLETE")
    click.echo("=" * 60)
    click.echo()
    
    summary = scan_result.get_summary()
    click.echo(f"Total Findings: {summary['total']}")
    click.echo(f"  🔴 Critical: {summary['critical']}")
    click.echo(f"  🟠 High:     {summary['high']}")
    click.echo(f"  🟡 Medium:   {summary['medium']}")
    click.echo(f"  🟢 Low:      {summary['low']}")
    click.echo(f"  ℹ️  Info:     {summary['info']}")
    click.echo()
    
    # Display findings
    if scan_result.findings:
        click.echo("-" * 60)
        click.echo("FINDINGS DETAIL")
        click.echo("-" * 60)
        click.echo()
        
        for finding in sorted(scan_result.findings, key=lambda f: f.get_severity_score(), reverse=True):
            severity_colors = {
                'CRITICAL': 'red',
                'HIGH': 'red',
                'MEDIUM': 'yellow',
                'LOW': 'green',
                'INFO': 'blue'
            }
            
            click.secho(f"[{finding.severity.value}] {finding.title}", 
                       fg=severity_colors.get(finding.severity.value, 'white'),
                       bold=True)
            click.echo(f"Resource: {finding.resource_id}")
            click.echo(f"Description: {finding.description}")
            if finding.recommendation:
                click.echo(f"Recommendation: {finding.recommendation}")
            click.echo()
    else:
        click.echo("✅ No findings detected - all checks passed!")
    
    click.echo("=" * 60)
    click.echo(f"Scan completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    click.echo("=" * 60)

    if output_json:
        with open(output_json, 'w', encoding='utf-8') as f:
            json.dump(scan_result.to_dict(), f, indent=2, default=str)
        click.echo(f"\n✓ Findings saved to {output_json}")


@cli.command()
def test_connection():
    """Test AWS credentials and connection."""
    
    click.echo("Testing AWS connection...")
    
    try:
        aws_client = AWSClient()
        
        if aws_client.verify_credentials():
            identity = aws_client.get_caller_identity()
            click.echo("✓ Connection successful!")
            click.echo(f"  Account ID: {identity['Account']}")
            click.echo(f"  User ARN: {identity['Arn']}")
            click.echo(f"  Region: {aws_client.region}")
        else:
            click.echo("❌ Connection failed - check your credentials", err=True)
            
    except Exception as e:
        click.echo(f"❌ Error: {str(e)}", err=True)


if __name__ == '__main__':
    cli()
