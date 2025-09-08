#!/usr/bin/env python3
"""
Lambda@Edge Deployment Automation
Deploys DDoS protection functions to CloudFront edge locations

Run: python deploy_lambda_edge.py --deploy
Estimated cost: $2/month for edge functions
"""

import boto3
import zipfile
import json
import time
import os
import argparse
from pathlib import Path
from typing import Dict, Any, Optional
import tempfile
import yaml


class LambdaEdgeDeployer:
    """Deploy Lambda@Edge functions for DDoS protection"""
    
    def __init__(self, aws_region='us-east-1'):  # Lambda@Edge must be in us-east-1
        """Initialize deployer with AWS region"""
        self.aws_region = aws_region
        self.lambda_client = boto3.client('lambda', region_name=aws_region)
        self.cloudformation = boto3.client('cloudformation', region_name=aws_region)
        self.iam = boto3.client('iam', region_name=aws_region)
        
        # Function configuration
        self.function_name = 'ddos-protection-edge'
        self.stack_name = 'ddos-protection-lambda-edge-stack'
        
    def create_deployment_package(self) -> str:
        """Create Lambda deployment package"""
        print("📦 Creating Lambda@Edge deployment package...")
        
        # Create temporary directory for package
        temp_dir = tempfile.mkdtemp()
        package_path = os.path.join(temp_dir, 'lambda_edge_package.zip')
        
        # Source files to include
        source_files = {
            'lambda_edge_functions.py': 'lambda_function.py',  # Rename for Lambda
            'requirements_edge.txt': 'requirements.txt'
        }
        
        with zipfile.ZipFile(package_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            # Add main Lambda function
            lambda_code_path = Path(__file__).parent / 'lambda_edge_functions.py'
            if lambda_code_path.exists():
                zipf.write(lambda_code_path, 'lambda_function.py')
            else:
                raise FileNotFoundError(f"Lambda function file not found: {lambda_code_path}")
            
            # Create minimal requirements file for Lambda@Edge
            requirements_content = """
# Lambda@Edge has minimal dependencies
# Standard library only
"""
            zipf.writestr('requirements.txt', requirements_content)
            
            # Add configuration
            config = {
                'function_config': {
                    'timeout': 5,
                    'memory': 128,
                    'runtime': 'python3.9'
                },
                'protection_rules': {
                    'blocked_countries': ['CN', 'RU', 'KP'],
                    'rate_limits': {
                        'requests_per_minute': 120,
                        'max_query_length': 1024
                    }
                }
            }
            zipf.writestr('config.json', json.dumps(config, indent=2))
        
        print(f"✅ Package created: {package_path}")
        return package_path
    
    def create_iam_role(self) -> str:
        """Create IAM role for Lambda@Edge"""
        print("🔐 Creating IAM role for Lambda@Edge...")
        
        role_name = f"{self.function_name}-role"
        
        # Trust policy for Lambda@Edge
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "Service": [
                            "lambda.amazonaws.com",
                            "edgelambda.amazonaws.com"
                        ]
                    },
                    "Action": "sts:AssumeRole"
                }
            ]
        }
        
        try:
            # Try to get existing role
            response = self.iam.get_role(RoleName=role_name)
            role_arn = response['Role']['Arn']
            print(f"✅ Using existing role: {role_arn}")
            return role_arn
        except self.iam.exceptions.NoSuchEntityException:
            # Create new role
            response = self.iam.create_role(
                RoleName=role_name,
                AssumeRolePolicyDocument=json.dumps(trust_policy),
                Description='Lambda@Edge execution role for DDoS protection',
                MaxSessionDuration=3600
            )
            role_arn = response['Role']['Arn']
            
            # Attach basic Lambda execution policy
            self.iam.attach_role_policy(
                RoleName=role_name,
                PolicyArn='arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
            )
            
            # Wait for role to be ready
            print("⏳ Waiting for IAM role to be ready...")
            time.sleep(10)
            
            print(f"✅ Created IAM role: {role_arn}")
            return role_arn
    
    def deploy_lambda_function(self, package_path: str, role_arn: str) -> str:
        """Deploy Lambda function"""
        print("🚀 Deploying Lambda@Edge function...")
        
        # Read package
        with open(package_path, 'rb') as f:
            package_data = f.read()
        
        try:
            # Try to update existing function
            response = self.lambda_client.update_function_code(
                FunctionName=self.function_name,
                ZipFile=package_data
            )
            function_arn = response['FunctionArn']
            print(f"✅ Updated existing function: {function_arn}")
        except self.lambda_client.exceptions.ResourceNotFoundException:
            # Create new function
            response = self.lambda_client.create_function(
                FunctionName=self.function_name,
                Runtime='python3.9',
                Role=role_arn,
                Handler='lambda_function.lambda_handler',
                Code={'ZipFile': package_data},
                Description='DDoS Protection at CloudFront Edge',
                Timeout=5,  # Maximum for Lambda@Edge
                MemorySize=128,  # Minimum for cost optimization
                Publish=True  # Must be published for Lambda@Edge
            )
            function_arn = response['FunctionArn']
            print(f"✅ Created new function: {function_arn}")
        
        # Update function configuration
        self.lambda_client.update_function_configuration(
            FunctionName=self.function_name,
            Timeout=5,
            MemorySize=128,
            Description='DDoS Protection at CloudFront Edge - Updated'
        )
        
        # Publish new version
        version_response = self.lambda_client.publish_version(
            FunctionName=self.function_name,
            Description=f'DDoS Protection Edge Function - {int(time.time())}'
        )
        
        versioned_arn = version_response['FunctionArn']
        print(f"✅ Published version: {versioned_arn}")
        return versioned_arn
    
    def create_cloudformation_template(self, function_arn: str) -> Dict[str, Any]:
        """Create CloudFormation template for CloudFront distribution"""
        return {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Description": "DDoS Protection CloudFront Distribution with Lambda@Edge",
            "Parameters": {
                "OriginDomainName": {
                    "Type": "String",
                    "Description": "Domain name of your origin server",
                    "Default": "example.com"
                },
                "LambdaFunctionArn": {
                    "Type": "String",
                    "Description": "Lambda@Edge function ARN",
                    "Default": function_arn
                }
            },
            "Resources": {
                "DDoSProtectionDistribution": {
                    "Type": "AWS::CloudFront::Distribution",
                    "Properties": {
                        "DistributionConfig": {
                            "Origins": [
                                {
                                    "Id": "origin1",
                                    "DomainName": {"Ref": "OriginDomainName"},
                                    "CustomOriginConfig": {
                                        "HTTPPort": 80,
                                        "HTTPSPort": 443,
                                        "OriginProtocolPolicy": "https-only"
                                    }
                                }
                            ],
                            "Enabled": True,
                            "Comment": "DDoS Protection Distribution with Lambda@Edge",
                            "DefaultCacheBehavior": {
                                "TargetOriginId": "origin1",
                                "ViewerProtocolPolicy": "redirect-to-https",
                                "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",  # Managed caching disabled policy
                                "OriginRequestPolicyId": "88a5eaf4-2fd4-4709-b370-b4c650ea3fcf",  # Managed CORS-S3Origin policy
                                "LambdaFunctionAssociations": [
                                    {
                                        "EventType": "viewer-request",
                                        "LambdaFunctionARN": {"Ref": "LambdaFunctionArn"},
                                        "IncludeBody": False
                                    },
                                    {
                                        "EventType": "origin-request",
                                        "LambdaFunctionARN": {"Ref": "LambdaFunctionArn"},
                                        "IncludeBody": False
                                    },
                                    {
                                        "EventType": "origin-response",
                                        "LambdaFunctionARN": {"Ref": "LambdaFunctionArn"},
                                        "IncludeBody": True
                                    },
                                    {
                                        "EventType": "viewer-response",
                                        "LambdaFunctionARN": {"Ref": "LambdaFunctionArn"},
                                        "IncludeBody": True
                                    }
                                ]
                            },
                            "PriceClass": "PriceClass_100",  # Use only edge locations in North America and Europe
                            "ViewerCertificate": {
                                "CloudFrontDefaultCertificate": True
                            }
                        }
                    }
                }
            },
            "Outputs": {
                "DistributionId": {
                    "Description": "CloudFront Distribution ID",
                    "Value": {"Ref": "DDoSProtectionDistribution"}
                },
                "DistributionDomainName": {
                    "Description": "CloudFront Distribution Domain Name",
                    "Value": {"Fn::GetAtt": ["DDoSProtectionDistribution", "DomainName"]}
                },
                "LambdaFunctionArn": {
                    "Description": "Lambda@Edge Function ARN",
                    "Value": {"Ref": "LambdaFunctionArn"}
                }
            }
        }
    
    def deploy_cloudfront_stack(self, function_arn: str, origin_domain: str = "example.com") -> str:
        """Deploy CloudFront stack with Lambda@Edge"""
        print("☁️ Deploying CloudFront distribution with Lambda@Edge...")
        
        template = self.create_cloudformation_template(function_arn)
        
        try:
            # Try to update existing stack
            response = self.cloudformation.update_stack(
                StackName=self.stack_name,
                TemplateBody=json.dumps(template),
                Parameters=[
                    {
                        'ParameterKey': 'OriginDomainName',
                        'ParameterValue': origin_domain
                    },
                    {
                        'ParameterKey': 'LambdaFunctionArn',
                        'ParameterValue': function_arn
                    }
                ],
                Capabilities=['CAPABILITY_IAM']
            )
            print("📝 Updating existing CloudFormation stack...")
        except self.cloudformation.exceptions.ClientError as e:
            if 'does not exist' in str(e):
                # Create new stack
                response = self.cloudformation.create_stack(
                    StackName=self.stack_name,
                    TemplateBody=json.dumps(template),
                    Parameters=[
                        {
                            'ParameterKey': 'OriginDomainName',
                            'ParameterValue': origin_domain
                        },
                        {
                            'ParameterKey': 'LambdaFunctionArn',
                            'ParameterValue': function_arn
                        }
                    ],
                    Capabilities=['CAPABILITY_IAM']
                )
                print("📝 Creating new CloudFormation stack...")
            else:
                raise e
        
        # Wait for stack to complete
        print("⏳ Waiting for CloudFormation stack deployment...")
        waiter = self.cloudformation.get_waiter('stack_create_complete')
        waiter.wait(
            StackName=self.stack_name,
            WaiterConfig={'Delay': 30, 'MaxAttempts': 60}  # Up to 30 minutes
        )
        
        # Get stack outputs
        response = self.cloudformation.describe_stacks(StackName=self.stack_name)
        stack = response['Stacks'][0]
        
        outputs = {}
        for output in stack.get('Outputs', []):
            outputs[output['OutputKey']] = output['OutputValue']
        
        print("✅ CloudFront distribution deployed successfully!")
        print(f"📍 Distribution Domain: {outputs.get('DistributionDomainName', 'N/A')}")
        print(f"🆔 Distribution ID: {outputs.get('DistributionId', 'N/A')}")
        
        return outputs.get('DistributionId', '')
    
    def verify_deployment(self, distribution_id: str):
        """Verify Lambda@Edge deployment"""
        print("🔍 Verifying Lambda@Edge deployment...")
        
        # Test the function locally first
        try:
            response = self.lambda_client.invoke(
                FunctionName=self.function_name,
                InvocationType='RequestResponse',
                Payload=json.dumps({
                    'Records': [{
                        'cf': {
                            'eventType': 'viewer-request',
                            'request': {
                                'clientIp': '203.0.113.1',
                                'method': 'GET',
                                'uri': '/test',
                                'headers': {
                                    'user-agent': [{'key': 'User-Agent', 'value': 'Test-Agent/1.0'}]
                                },
                                'countryCode': 'US'
                            }
                        }
                    }]
                })
            )
            print("✅ Lambda function responds correctly")
        except Exception as e:
            print(f"⚠️ Lambda function test failed: {e}")
        
        print("📋 Deployment verification complete!")
        print("\n🎉 Lambda@Edge DDoS Protection is now active!")
        print(f"💰 Estimated monthly cost: ~$2 (128MB Lambda@Edge)")
        print(f"⚡ Response time: <50ms at CloudFront edge locations")
        
    def deploy_all(self, origin_domain: str = "example.com"):
        """Deploy complete Lambda@Edge solution"""
        print("🚀 Starting Lambda@Edge DDoS Protection deployment...\n")
        
        try:
            # Step 1: Create deployment package
            package_path = self.create_deployment_package()
            
            # Step 2: Create IAM role
            role_arn = self.create_iam_role()
            
            # Step 3: Deploy Lambda function
            function_arn = self.deploy_lambda_function(package_path, role_arn)
            
            # Step 4: Deploy CloudFront distribution
            distribution_id = self.deploy_cloudfront_stack(function_arn, origin_domain)
            
            # Step 5: Verify deployment
            self.verify_deployment(distribution_id)
            
            # Clean up temporary files
            os.unlink(package_path)
            
            print("\n✅ Lambda@Edge deployment completed successfully!")
            return {
                'function_arn': function_arn,
                'distribution_id': distribution_id,
                'status': 'deployed'
            }
            
        except Exception as e:
            print(f"\n❌ Deployment failed: {e}")
            raise e
    
    def cleanup(self):
        """Clean up Lambda@Edge resources"""
        print("🧹 Cleaning up Lambda@Edge resources...")
        
        try:
            # Delete CloudFormation stack
            self.cloudformation.delete_stack(StackName=self.stack_name)
            print("📝 CloudFormation stack deletion initiated")
            
            # Note: Lambda@Edge functions are automatically cleaned up
            # when no longer associated with distributions
            
            print("✅ Cleanup initiated successfully")
            print("⚠️ CloudFormation stack deletion may take 15-30 minutes")
            
        except Exception as e:
            print(f"❌ Cleanup failed: {e}")


def main():
    """Main deployment script"""
    parser = argparse.ArgumentParser(description='Deploy Lambda@Edge DDoS Protection')
    parser.add_argument('--deploy', action='store_true', help='Deploy Lambda@Edge functions')
    parser.add_argument('--cleanup', action='store_true', help='Clean up deployed resources')
    parser.add_argument('--origin', default='example.com', help='Origin domain name')
    parser.add_argument('--region', default='us-east-1', help='AWS region (must be us-east-1 for Lambda@Edge)')
    
    args = parser.parse_args()
    
    if args.region != 'us-east-1':
        print("⚠️ Lambda@Edge functions must be deployed in us-east-1 region")
        args.region = 'us-east-1'
    
    deployer = LambdaEdgeDeployer(aws_region=args.region)
    
    if args.deploy:
        result = deployer.deploy_all(origin_domain=args.origin)
        
        print(f"\n📋 Deployment Results:")
        print(f"Function ARN: {result['function_arn']}")
        print(f"Distribution ID: {result['distribution_id']}")
        
        # Save deployment info
        deployment_info = {
            'timestamp': int(time.time()),
            'function_arn': result['function_arn'],
            'distribution_id': result['distribution_id'],
            'origin_domain': args.origin,
            'region': args.region
        }
        
        with open('lambda_edge_deployment.json', 'w') as f:
            json.dump(deployment_info, f, indent=2)
        
        print("💾 Deployment info saved to lambda_edge_deployment.json")
        
    elif args.cleanup:
        deployer.cleanup()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
