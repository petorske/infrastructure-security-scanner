# Infrastructure Security Scanner

A Python-based security scanner that assesses AWS infrastructure against security best practices and CIS benchmarks.

## Features

- **S3 Security Assessment**: Public access, encryption, versioning, and logging checks
- **IAM Security Review**: MFA status, access key age, overly permissive policies
- **Network Security Analysis**: Security group misconfigurations, public exposure risks
- **Multiple Report Formats**: Console output, JSON export, HTML reports

## Requirements

- Python 3.9+
- AWS Account with read-only access
- AWS credentials configured

## Installation

```powershell
# Clone the repository
git clone https://github.com/petorske/infrastructure-security-scanner.git
cd infrastructure-security-scanner

# Create virtual environment
python -m venv venv
venv\Scripts\activate

# Install dependencies
pip install boto3 botocore click colorama jinja2 python-dotenv

# Configure AWS credentials
copy .env.example .env
# Edit .env with your AWS credentials
```

## Usage

```bash
# Run full scan
python -m scanner.cli scan --profile default

# Scan specific services
python -m scanner.cli scan --services s3,iam

# Generate HTML report
python -m scanner.cli scan --output-html report.html

# Export findings as JSON
python -m scanner.cli scan --output-json findings.json
```

## Project Structure

```
infrastructure-security-scanner/
├── scanner/           # Main application code
│   ├── aws/          # AWS service scanners
│   ├── models/       # Data models
│   └── reporting/    # Report generators
├── templates/        # HTML report templates
└── tests/           # Unit tests
```

## Roadmap

- [x] AWS S3 scanner
- [ ] AWS IAM scanner
- [ ] AWS EC2/Network scanner
- [ ] Multi-account support
- [ ] Azure support
- [ ] Automated remediation suggestions
- [ ] ServiceNow integration

## Contributing

Contributions welcome! Please open an issue or submit a pull request.

## License

MIT License
