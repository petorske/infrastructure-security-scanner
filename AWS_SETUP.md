# AWS Setup Guide

This guide walks you through setting up AWS access for the Infrastructure Security Scanner.

## Option 1: New AWS Account (Recommended for Learning)

### Step 1: Create AWS Account

1. Go to [https://aws.amazon.com/](https://aws.amazon.com/)
2. Click "Create an AWS Account"
3. Follow the signup process (requires email and credit card)
4. **Important**: You won't be charged for scanning - API read calls are free within normal usage limits

### Step 2: Secure Your Root Account

1. Log into AWS Console
2. Go to IAM → Dashboard
3. Enable MFA on root account:
   - Click "Add MFA" under Security recommendations
   - Use authenticator app (Google Authenticator, Authy, etc.)
   - Scan QR code and enter two consecutive codes
4. **Never use root account for daily operations**

### Step 3: Create IAM User for Scanner

1. In IAM Console, click "Users" → "Create user"
2. User name: `security-scanner`
3. Select "Programmatic access" (not console access)
4. Click "Next: Permissions"

### Step 4: Attach Permissions

**Option A: Use AWS Managed Policy (Easier)**
1. Click "Attach existing policies directly"
2. Search for and select: `SecurityAudit`
3. This gives read-only access to security configurations

**Option B: Custom Least-Privilege Policy (More Secure)**
1. Click "Create policy"
2. Click "JSON" tab
3. Paste the policy below:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "S3SecurityScan",
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetEncryptionConfiguration",
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    },
    {
      "Sid": "IAMSecurityScan",
      "Effect": "Allow",
      "Action": [
        "iam:GetAccountSummary",
        "iam:GetAccountPasswordPolicy",
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:GetUser",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:ListUserPolicies",
        "iam:ListAttachedUserPolicies",
        "iam:GetUserPolicy",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:ListRoles",
        "iam:GetRole",
        "iam:ListRolePolicies",
        "iam:ListAttachedRolePolicies"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2SecurityScan",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:DescribeImages"
      ],
      "Resource": "*"
    }
  ]
}
```

4. Click "Next: Tags" (optional, skip if desired)
5. Click "Next: Review"
6. Name: `SecurityScannerReadOnly`
7. Click "Create policy"
8. Go back to user creation, refresh policies, and attach your custom policy

### Step 5: Create Access Keys

1. After user is created, click on the username
2. Go to "Security credentials" tab
3. Scroll to "Access keys" section
4. Click "Create access key"
5. Select "Command Line Interface (CLI)"
6. Check acknowledgment box
7. Click "Next" → "Create access key"
8. **IMPORTANT**: Download the CSV or copy both:
   - Access key ID (starts with `AKIA...`)
   - Secret access key (only shown once!)
9. Store securely - you'll need these for the scanner

### Step 6: Configure Scanner Credentials

1. In your project directory, copy the example environment file:
   ```powershell
   copy .env.example .env
   ```

2. Edit `.env` and add your credentials:
   ```
   AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
   AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
   AWS_DEFAULT_REGION=us-east-1
   ```

3. **NEVER commit `.env` to Git** - it's already in `.gitignore`

---

## Option 2: Use Existing AWS Account

If you already have an AWS account:

1. Follow Steps 3-6 above to create the scanner user
2. Make sure your existing account has some resources to scan
3. Consider creating a separate AWS account if you want to test with intentionally vulnerable resources

---

## Creating Test Resources (Optional)

To test the scanner, create some intentionally misconfigured resources:

### Test S3 Buckets

```powershell
# Create bucket with default (SSE-S3) encryption — scanner will flag as KMS recommended
aws s3 mb s3://test-scanner-unencrypted-<unique-suffix>

# Create bucket with public access enabled
aws s3 mb s3://test-scanner-public-<unique-suffix>
aws s3api put-public-access-block `
  --bucket test-scanner-public-<unique-suffix> `
  --public-access-block-configuration "BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"
```

### Test IAM User

```powershell
# Create test user without MFA
aws iam create-user --user-name test-user-no-mfa

# Create access key
aws iam create-access-key --user-name test-user-no-mfa
```

### Test Security Group

```powershell
# Get default VPC ID
$VPC_ID = aws ec2 describe-vpcs --filters "Name=isDefault,Values=true" --query "Vpcs[0].VpcId" --output text

# Create overly permissive security group
aws ec2 create-security-group `
  --group-name test-insecure-sg `
  --description "Test security group with SSH open to world" `
  --vpc-id $VPC_ID

# Add rule allowing SSH from anywhere
aws ec2 authorize-security-group-ingress `
  --group-name test-insecure-sg `
  --protocol tcp `
  --port 22 `
  --cidr 0.0.0.0/0
```

**Remember to delete these test resources when done!**

---

## Verification

Test your credentials:

```powershell
# Activate virtual environment
venv\Scripts\activate

# Test AWS access
python -c "import boto3; sts = boto3.client('sts'); print(sts.get_caller_identity())"
```

You should see output like:
```json
{
  "UserId": "AIDAXXXXXXXXXXXXXXXXX",
  "Account": "123456789012",
  "Arn": "arn:aws:iam::123456789012:user/security-scanner"
}
```

---

## Cost Management

- Read-only API calls are free within normal usage limits
- Delete test resources after scanning to avoid unnecessary charges
- Set up AWS Billing Budgets with cost thresholds and email alerts

---

## Troubleshooting

**"Access Denied" errors:**
- Verify IAM policy is attached to user
- Check that credentials in `.env` are correct
- Ensure region is set (some APIs require specific regions)

**"No credentials found":**
- Check `.env` file exists and has correct variable names
- Verify virtual environment is activated
- Try setting credentials in `~/.aws/credentials` as backup

**Rate limiting:**
- Normal scanning won't hit rate limits
- If you do, the scanner will automatically retry with exponential backoff

---

## Security Best Practices

1. ✅ Never commit credentials to Git
2. ✅ Use least-privilege IAM policies
3. ✅ Rotate access keys every 90 days
4. ✅ Delete unused access keys
5. ✅ Monitor CloudTrail logs for scanner activity
6. ✅ Use separate AWS account for testing vulnerable configs

---

## Next Steps

Once credentials are configured, return to main README.md to run your first scan!
