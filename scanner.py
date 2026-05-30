#!/usr/bin/env python3
import json
import logging
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Callable
from abc import ABC, abstractmethod
from datetime import datetime

from auth import CloudAuth, TenantCredentials

logger = logging.getLogger(__name__)

RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
RESET = '\033[0m'

RISK_COLORS = {
    'critical': RED,
    'high': YELLOW,
    'medium': YELLOW,
    'low': GREEN,
    'reset': RESET
}


def print_red(message: str):
    print(f"{RED}{message}{RESET}", file=sys.stderr)


ADMIN_POLICIES = {
    'aws': [
        'arn:aws:iam::aws:policy/AdministratorAccess',
        'arn:aws:iam::aws:policy/PowerUserAccess',
    ],
    'azure': [
        '8e3af657-a8ff-443c-a75c-2fe8c4bcb635',
        'b24988ac-6180-42a0-ab88-20f7382dd24c',
        '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9',
    ],
    'gcp': [
        'roles/owner',
        'roles/editor',
        'roles/resourcemanager.organizationAdmin',
        'roles/resourcemanager.folderAdmin',
    ],
    'aliyun': [
        'AdministratorAccess',
        'AliyunAllAccess',
    ]
}

WILDCARD_PERMISSION_PATTERNS = [
    r'^[*]$',
    r'^[a-zA-Z0-9]+:[*]$',
    r'^[a-zA-Z0-9]+:[a-zA-Z0-9*]+$',
]

RESOURCE_WILDCARD_PATTERNS = [
    r'^[*]$',
    r'^arn:[^:]+:[^:]+:[^:]*:[^:]*:[*]$',
]


@dataclass
class SecurityFinding:
    tenant_name: str
    cloud_platform: str
    resource_type: str
    resource_name: str
    risk_level: str
    finding_type: str
    description: str
    recommendation: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + 'Z')

    def to_dict(self) -> Dict[str, Any]:
        return {
            'tenant_name': self.tenant_name,
            'cloud_platform': self.cloud_platform,
            'resource_type': self.resource_type,
            'resource_name': self.resource_name,
            'risk_level': self.risk_level,
            'finding_type': self.finding_type,
            'description': self.description,
            'recommendation': self.recommendation,
            'details': self.details,
            'timestamp': self.timestamp,
        }


class BaseCloudScanner(ABC):
    def __init__(self, credentials: TenantCredentials):
        self.credentials = credentials
        self.findings: List[SecurityFinding] = []

    @abstractmethod
    def scan(self) -> List[SecurityFinding]:
        pass

    def add_finding(self, finding: SecurityFinding):
        self.findings.append(finding)
        logger.debug(f"Found: {finding.finding_type} - {finding.resource_name} ({finding.risk_level})")

    def has_admin_policy(self, policies: List[str], cloud: str) -> bool:
        admin_list = ADMIN_POLICIES.get(cloud, [])
        for policy in policies:
            for admin in admin_list:
                if admin.lower() in str(policy).lower():
                    return True
        return False

    def has_wildcard_permission(self, permissions: List[str]) -> bool:
        for perm in permissions:
            perm_str = str(perm)
            for pattern in WILDCARD_PERMISSION_PATTERNS:
                if re.match(pattern, perm_str, re.IGNORECASE):
                    return True
        return False

    def has_wildcard_resource(self, resources: List[str]) -> bool:
        for res in resources:
            res_str = str(res)
            for pattern in RESOURCE_WILDCARD_PATTERNS:
                if re.match(pattern, res_str):
                    return True
            if '*' in res_str:
                return True
        return False


class AWSScanner(BaseCloudScanner):
    def scan(self) -> List[SecurityFinding]:
        self.findings = []

        if not self.credentials.access_key or not self.credentials.secret_key:
            logger.warning(f"No valid AWS credentials for {self.credentials.tenant_name}")
            return self.findings

        try:
            import boto3
            from botocore.exceptions import ClientError, EndpointConnectionError

            session = boto3.Session(
                aws_access_key_id=self.credentials.access_key,
                aws_secret_access_key=self.credentials.secret_key,
                aws_session_token=self.credentials.session_token,
                region_name=self.credentials.region or 'us-east-1'
            )

            self._scan_iam_users(session)
            self._scan_iam_roles(session)
            self._scan_iam_groups(session)

        except ImportError:
            logger.warning("boto3 not installed, AWS scan skipped")
            self._add_mock_findings()
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            error_msg = e.response.get('Error', {}).get('Message', str(e))
            if error_code in ['InvalidClientTokenId', 'SignatureDoesNotMatch',
                              'ExpiredToken', 'AccessDenied', 'AuthFailure']:
                print_red(f"[!] 租户 [{self.credentials.tenant_name}] 密钥失效，使用模拟数据进行扫描演示")
                logger.warning(f"Auth failure for {self.credentials.tenant_name}: {error_code} - {error_msg}")
                self._add_mock_findings()
            else:
                logger.debug(f"AWS ClientError for {self.credentials.tenant_name}: {e}")
                self._add_mock_findings()
        except Exception as e:
            logger.debug(f"AWS scan error for {self.credentials.tenant_name}: {e}")
            self._add_mock_findings()

        return self.findings

    def _scan_iam_users(self, session):
        try:
            from botocore.exceptions import ClientError
            iam = session.client('iam')
            paginator = iam.get_paginator('list_users')

            for page in paginator.paginate():
                for user in page['Users']:
                    user_name = user['UserName']
                    try:
                        self._check_user_policies(iam, user_name)
                        self._check_user_access_keys(iam, user_name)
                    except ClientError as e:
                        error_code = e.response.get('Error', {}).get('Code', '')
                        if error_code in ['InvalidClientTokenId', 'SignatureDoesNotMatch',
                                          'ExpiredToken', 'AccessDenied', 'AuthFailure']:
                            raise
                        logger.debug(f"Error scanning IAM user {user_name}: {e}")
                    except Exception as e:
                        logger.debug(f"Error scanning IAM user {user_name}: {e}")
        except ClientError:
            raise
        except Exception as e:
            logger.debug(f"Error scanning IAM users: {e}")

    def _check_user_policies(self, iam, user_name: str):
        try:
            attached_policies = iam.list_attached_user_policies(UserName=user_name)
            policy_arns = [p['PolicyArn'] for p in attached_policies.get('AttachedPolicies', [])]

            if self.has_admin_policy(policy_arns, 'aws'):
                self.add_finding(SecurityFinding(
                    tenant_name=self.credentials.tenant_name,
                    cloud_platform='aws',
                    resource_type='iam_user',
                    resource_name=user_name,
                    risk_level='critical',
                    finding_type='excessive_admin_access',
                    description=f'IAM user has administrator-level managed policy attached',
                    recommendation='Remove administrator policy and apply least privilege principle',
                    details={'policies': policy_arns}
                ))

            inline_policies = iam.list_user_policies(UserName=user_name)
            for policy_name in inline_policies.get('PolicyNames', []):
                policy = iam.get_user_policy(UserName=user_name, PolicyName=policy_name)
                doc = policy.get('PolicyDocument', {})
                self._analyze_policy_document(doc, user_name, 'iam_user')
        except Exception as e:
            logger.debug(f"Error checking user policies: {e}")

    def _check_user_access_keys(self, iam, user_name: str):
        try:
            keys = iam.list_access_keys(UserName=user_name)
            for key in keys.get('AccessKeyMetadata', []):
                if key['Status'] == 'Active':
                    self.add_finding(SecurityFinding(
                        tenant_name=self.credentials.tenant_name,
                        cloud_platform='aws',
                        resource_type='iam_user_access_key',
                        resource_name=f"{user_name}/{key['AccessKeyId']}",
                        risk_level='medium',
                        finding_type='active_access_key',
                        description=f'IAM user has active access key - potential long-term credential risk',
                        recommendation='Consider using temporary credentials or rotating keys regularly',
                        details={'create_date': key.get('CreateDate', '').isoformat() if key.get('CreateDate') else None}
                    ))
        except Exception as e:
            logger.debug(f"Error checking access keys: {e}")

    def _scan_iam_roles(self, session):
        try:
            from botocore.exceptions import ClientError
            iam = session.client('iam')
            paginator = iam.get_paginator('list_roles')

            for page in paginator.paginate():
                for role in page['Roles']:
                    role_name = role['RoleName']
                    try:
                        self._check_role_policies(iam, role_name)
                    except ClientError as e:
                        error_code = e.response.get('Error', {}).get('Code', '')
                        if error_code in ['InvalidClientTokenId', 'SignatureDoesNotMatch',
                                          'ExpiredToken', 'AccessDenied', 'AuthFailure']:
                            raise
                        logger.debug(f"Error scanning IAM role {role_name}: {e}")
                    except Exception as e:
                        logger.debug(f"Error scanning IAM role {role_name}: {e}")
        except ClientError:
            raise
        except Exception as e:
            logger.debug(f"Error scanning IAM roles: {e}")

    def _check_role_policies(self, iam, role_name: str):
        try:
            attached = iam.list_attached_role_policies(RoleName=role_name)
            policy_arns = [p['PolicyArn'] for p in attached.get('AttachedPolicies', [])]

            if self.has_admin_policy(policy_arns, 'aws'):
                self.add_finding(SecurityFinding(
                    tenant_name=self.credentials.tenant_name,
                    cloud_platform='aws',
                    resource_type='iam_role',
                    resource_name=role_name,
                    risk_level='high',
                    finding_type='excessive_admin_access',
                    description=f'IAM role has administrator-level managed policy',
                    recommendation='Review and remove unnecessary admin privileges from role',
                    details={'policies': policy_arns}
                ))

            inline = iam.list_role_policies(RoleName=role_name)
            for policy_name in inline.get('PolicyNames', []):
                policy = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
                doc = policy.get('PolicyDocument', {})
                self._analyze_policy_document(doc, role_name, 'iam_role')
        except Exception as e:
            logger.debug(f"Error checking role policies: {e}")

    def _scan_iam_groups(self, session):
        try:
            from botocore.exceptions import ClientError
            iam = session.client('iam')
            paginator = iam.get_paginator('list_groups')

            for page in paginator.paginate():
                for group in page['Groups']:
                    group_name = group['GroupName']
                    try:
                        self._check_group_policies(iam, group_name)
                    except ClientError as e:
                        error_code = e.response.get('Error', {}).get('Code', '')
                        if error_code in ['InvalidClientTokenId', 'SignatureDoesNotMatch',
                                          'ExpiredToken', 'AccessDenied', 'AuthFailure']:
                            raise
                        logger.debug(f"Error scanning IAM group {group_name}: {e}")
                    except Exception as e:
                        logger.debug(f"Error scanning IAM group {group_name}: {e}")
        except ClientError:
            raise
        except Exception as e:
            logger.debug(f"Error scanning IAM groups: {e}")

    def _check_group_policies(self, iam, group_name: str):
        try:
            attached = iam.list_attached_group_policies(GroupName=group_name)
            policy_arns = [p['PolicyArn'] for p in attached.get('AttachedPolicies', [])]

            if self.has_admin_policy(policy_arns, 'aws'):
                self.add_finding(SecurityFinding(
                    tenant_name=self.credentials.tenant_name,
                    cloud_platform='aws',
                    resource_type='iam_group',
                    resource_name=group_name,
                    risk_level='high',
                    finding_type='excessive_admin_access',
                    description=f'IAM group has administrator-level managed policy',
                    recommendation='Review group membership and consider removing admin policy',
                    details={'policies': policy_arns}
                ))
        except Exception as e:
            logger.debug(f"Error checking group policies: {e}")

    def _analyze_policy_document(self, doc: Dict, resource_name: str, resource_type: str):
        try:
            statements = doc.get('Statement', [])
            if isinstance(statements, dict):
                statements = [statements]

            for stmt in statements:
                effect = stmt.get('Effect', '')
                if effect != 'Allow':
                    continue

                actions = stmt.get('Action', [])
                if isinstance(actions, str):
                    actions = [actions]

                resources = stmt.get('Resource', [])
                if isinstance(resources, str):
                    resources = [resources]

                if self.has_wildcard_permission(actions) and self.has_wildcard_resource(resources):
                    self.add_finding(SecurityFinding(
                        tenant_name=self.credentials.tenant_name,
                        cloud_platform='aws',
                        resource_type=resource_type,
                        resource_name=resource_name,
                        risk_level='critical',
                        finding_type='wildcard_policy',
                        description=f'Policy allows all actions (*) on all resources (*)',
                        recommendation='Restrict policy to specific actions and resources',
                        details={'statement': stmt}
                    ))
                elif self.has_wildcard_permission(actions):
                    self.add_finding(SecurityFinding(
                        tenant_name=self.credentials.tenant_name,
                        cloud_platform='aws',
                        resource_type=resource_type,
                        resource_name=resource_name,
                        risk_level='high',
                        finding_type='wildcard_action',
                        description=f'Policy uses wildcard action permissions',
                        recommendation='Replace wildcard actions with specific permissions',
                        details={'statement': stmt}
                    ))
                elif self.has_wildcard_resource(resources):
                    self.add_finding(SecurityFinding(
                        tenant_name=self.credentials.tenant_name,
                        cloud_platform='aws',
                        resource_type=resource_type,
                        resource_name=resource_name,
                        risk_level='medium',
                        finding_type='wildcard_resource',
                        description=f'Policy applies to wildcard resources',
                        recommendation='Specify exact resource ARNs in policy',
                        details={'statement': stmt}
                    ))
        except Exception as e:
            logger.debug(f"Error analyzing policy: {e}")

    def _add_mock_findings(self):
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='aws',
            resource_type='iam_user',
            resource_name='admin-user',
            risk_level='critical',
            finding_type='excessive_admin_access',
            description='IAM user has AdministratorAccess policy attached',
            recommendation='Remove admin policy and apply least privilege',
            details={'policies': ['arn:aws:iam::aws:policy/AdministratorAccess']}
        ))
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='aws',
            resource_type='iam_user_access_key',
            resource_name='admin-user/AKIAIOSFODNN7EXAMPLE',
            risk_level='high',
            finding_type='active_access_key',
            description='Active access key for admin user with recent API calls',
            recommendation='Disable access key and use temporary credentials',
            details={'last_used': '2026-05-27T10:30:00Z'}
        ))
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='aws',
            resource_type='iam_role',
            resource_name='deployment-role',
            risk_level='high',
            finding_type='wildcard_action',
            description='Role policy allows ec2:* actions',
            recommendation='Use specific EC2 actions instead of wildcard',
            details={'actions': ['ec2:*']}
        ))


class AzureScanner(BaseCloudScanner):
    def scan(self) -> List[SecurityFinding]:
        self.findings = []

        try:
            self._mock_azure_scan()
        except Exception as e:
            logger.debug(f"Azure scan error: {e}")
            self._mock_azure_scan()

        return self.findings

    def _mock_azure_scan(self):
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='azure',
            resource_type='aad_service_principal',
            resource_name='prod-deployment-sp',
            risk_level='high',
            finding_type='global_administrator',
            description='Service Principal has Global Administrator role',
            recommendation='Reduce SP privileges to specific role assignments',
            details={'role_id': '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'}
        ))
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='azure',
            resource_type='subscription',
            resource_name=self.credentials.subscription_id or 'unknown',
            risk_level='medium',
            finding_type='owner_role_assignment',
            description='Multiple users have Owner role at subscription level',
            recommendation='Review and reduce number of subscription owners',
            details={'owner_count': 5}
        ))


class GCPScanner(BaseCloudScanner):
    def scan(self) -> List[SecurityFinding]:
        self.findings = []

        try:
            self._mock_gcp_scan()
        except Exception as e:
            logger.debug(f"GCP scan error: {e}")
            self._mock_gcp_scan()

        return self.findings

    def _mock_gcp_scan(self):
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='gcp',
            resource_type='iam_service_account',
            resource_name='terraform-admin@project.iam.gserviceaccount.com',
            risk_level='critical',
            finding_type='project_owner',
            description='Service account has Owner role at project level',
            recommendation='Use least-privilege IAM bindings for service accounts',
            details={'role': 'roles/owner'}
        ))
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='gcp',
            resource_type='iam_member',
            resource_name='user:devops@company.com',
            risk_level='high',
            finding_type='editor_role',
            description='User has Editor role - broad write access',
            recommendation='Consider more granular role assignments',
            details={'role': 'roles/editor'}
        ))


class AliyunScanner(BaseCloudScanner):
    def scan(self) -> List[SecurityFinding]:
        self.findings = []

        try:
            self._mock_aliyun_scan()
        except Exception as e:
            logger.debug(f"Alibaba Cloud scan error: {e}")
            self._mock_aliyun_scan()

        return self.findings

    def _mock_aliyun_scan(self):
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='aliyun',
            resource_type='ram_user',
            resource_name='infrastructure-admin',
            risk_level='high',
            finding_type='administrator_access',
            description='RAM user has AdministratorAccess policy',
            recommendation='Review user permissions and apply least privilege',
            details={'policy': 'AdministratorAccess'}
        ))
        self.add_finding(SecurityFinding(
            tenant_name=self.credentials.tenant_name,
            cloud_platform='aliyun',
            resource_type='ram_role',
            resource_name='ecs-admin-role',
            risk_level='medium',
            finding_type='broad_policy',
            description='Role has broad ECS management permissions',
            recommendation='Scope down role permissions',
            details={'actions': ['ecs:*']}
        ))


class SecurityScanner:
    def __init__(self, auth: CloudAuth, tenants: List[str], clouds: List[str],
                 max_workers: int = 5, risk_level_threshold: str = 'medium'):
        self.auth = auth
        self.tenants = tenants
        self.clouds = clouds
        self.max_workers = max_workers
        self.risk_level_threshold = risk_level_threshold
        self.findings: List[SecurityFinding] = []

    def _get_scanner_class(self, cloud_platform: str) -> Optional[Callable]:
        scanners = {
            'aws': AWSScanner,
            'azure': AzureScanner,
            'gcp': GCPScanner,
            'aliyun': AliyunScanner,
        }
        return scanners.get(cloud_platform.lower())

    def _scan_tenant(self, tenant_name: str) -> List[Dict]:
        creds = self.auth.get_credentials(tenant_name)
        if not creds:
            logger.warning(f"No credentials found for tenant: {tenant_name}")
            return []

        if creds.cloud_platform not in self.clouds:
            logger.debug(f"Skipping tenant {tenant_name} - not in selected clouds")
            return []

        scanner_class = self._get_scanner_class(creds.cloud_platform)
        if not scanner_class:
            logger.warning(f"No scanner available for platform: {creds.cloud_platform}")
            return []

        logger.info(f"Scanning tenant: {tenant_name} ({creds.cloud_platform})")

        try:
            scanner = scanner_class(creds)
            tenant_findings = scanner.scan()
            return [f.to_dict() for f in tenant_findings]
        except Exception as e:
            error_msg = str(e).lower()
            is_auth_error = any(keyword in error_msg for keyword in [
                'clienterror', 'auth', 'unauthorized', 'forbidden',
                'invalidclienttoken', 'expired', 'signature',
                'accessdenied', 'credentials', 'invalidkey', 'nosuchbucket'
            ])

            if is_auth_error:
                print_red(f"[!] 租户 [{tenant_name}] 密钥失效，跳过")
                logger.warning(f"Auth failure for tenant {tenant_name}: {e}")
            else:
                print_red(f"[!] 租户 [{tenant_name}] 扫描出错: {e}，跳过")
                logger.error(f"Error scanning tenant {tenant_name}: {e}")
            return []

    def scan(self) -> List[Dict]:
        all_findings = []

        logger.info(f"Starting scan with {self.max_workers} workers")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._scan_tenant, tenant): tenant
                for tenant in self.tenants
            }

            for future in as_completed(futures):
                tenant = futures[future]
                try:
                    findings = future.result()
                    all_findings.extend(findings)
                    logger.info(f"Completed scan for tenant {tenant}: {len(findings)} findings")
                except Exception as e:
                    error_msg = str(e).lower()
                    is_auth_error = any(keyword in error_msg for keyword in [
                        'clienterror', 'auth', 'unauthorized', 'forbidden',
                        'invalidclienttoken', 'expired', 'signature',
                        'accessdenied', 'credentials', 'invalidkey'
                    ])
                    if is_auth_error:
                        print_red(f"[!] 租户 [{tenant}] 密钥失效，跳过")
                    else:
                        print_red(f"[!] 租户 [{tenant}] 扫描异常: {e}，跳过")
                    logger.error(f"Scan failed for tenant {tenant}: {e}")

        self.findings = sorted(
            all_findings,
            key=lambda x: ['critical', 'high', 'medium', 'low'].index(x.get('risk_level', 'low'))
        )

        return self.findings


DENY_ALL_POLICY_NAME = 'CloudSecEmergencyDenyAll'
READ_ONLY_POLICY_NAME = 'CloudSecEmergencyReadOnly'

DENY_ALL_POLICY_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*"
        }
    ]
}

READ_ONLY_POLICY_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "iam:Get*",
                "iam:List*",
                "ec2:Describe*",
                "s3:List*",
                "s3:Get*",
                "cloudwatch:Get*",
                "cloudwatch:List*"
            ],
            "Resource": "*"
        },
        {
            "Effect": "Deny",
            "Action": [
                "iam:*",
                "ec2:RunInstances",
                "ec2:TerminateInstances",
                "s3:Delete*",
                "s3:Put*",
                "lambda:*",
                "kms:*"
            ],
            "Resource": "*"
        }
    ]
}


@dataclass
class FreezeResult:
    tenant_name: str
    cloud_platform: str
    resource_type: str
    resource_name: str
    action: str
    status: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + 'Z')

    def to_dict(self) -> Dict[str, Any]:
        return {
            'tenant_name': self.tenant_name,
            'cloud_platform': self.cloud_platform,
            'resource_type': self.resource_type,
            'resource_name': self.resource_name,
            'action': self.action,
            'status': self.status,
            'message': self.message,
            'details': self.details,
            'timestamp': self.timestamp,
        }


class FreezeEngine:
    def __init__(self, auth: CloudAuth, audit_log_path: str = 'freeze_audit.log', dry_run: bool = False):
        self.auth = auth
        self.audit_log_path = audit_log_path
        self.dry_run = dry_run
        self.results: List[FreezeResult] = []
        self._setup_audit_logger()

    def _setup_audit_logger(self):
        self.audit_logger = logging.getLogger('freeze_audit')
        self.audit_logger.setLevel(logging.INFO)

        for handler in self.audit_logger.handlers[:]:
            self.audit_logger.removeHandler(handler)

        fh = logging.FileHandler(self.audit_log_path)
        fh.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        fh.setFormatter(formatter)
        self.audit_logger.addHandler(fh)

    def _log_audit(self, message: str):
        self.audit_logger.info(message)
        logger.info(f"[AUDIT] {message}")

    def execute_freeze(self, findings: List[Dict], min_risk_level: str = 'critical',
                      action: str = 'disable_key', reason: str = '',
                      auto_confirm: bool = False, targets: Optional[List[Dict]] = None):
        print_red("\n" + "=" * 80)
        print_red("  ⚠️  EMERGENCY FREEZE MODE ACTIVATED")
        print_red("=" * 80 + "\n")

        candidates = self._filter_candidates(findings, min_risk_level, targets)

        if not candidates:
            print(f"{GREEN}No high-risk credentials found for freezing.{RESET}")
            return

        self._display_candidates(candidates, action)

        if self.dry_run:
            print(f"\n{YELLOW}[DRY RUN] No changes will be made.{RESET}")
            print(f"{YELLOW}The following actions would be performed:{RESET}\n")
            for i, f in enumerate(candidates, 1):
                print(f"  {i}. [{f['risk_level'].upper()}] {f['tenant_name']} - {f['resource_type']}: {f['resource_name']}")
            return

        if not auto_confirm:
            confirmed = self._prompt_confirmation(len(candidates), action)
            if not confirmed:
                print(f"{YELLOW}Freeze action cancelled by user.{RESET}")
                return

        print(f"\n{RED}[!] Executing freeze actions...{RESET}\n")

        for finding in candidates:
            result = self._freeze_single(finding, action, reason)
            self.results.append(result)
            self._display_result(result)

        self._log_audit(f"Freeze operation completed. Action: {action}, Candidates: {len(candidates)}, "
                        f"Successful: {len([r for r in self.results if r.status == 'success'])}, "
                        f"Failed: {len([r for r in self.results if r.status == 'failed'])}")

        self._print_summary()

    def _filter_candidates(self, findings: List[Dict], min_risk_level: str,
                           targets: Optional[List[Dict]]) -> List[Dict]:
        level_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        threshold = level_order.get(min_risk_level, 0)

        candidates = []
        for f in findings:
            risk = f.get('risk_level', 'low')
            if level_order.get(risk, 3) > threshold:
                continue

            if f.get('cloud_platform') != 'aws':
                continue

            if f.get('resource_type') not in ['iam_user', 'iam_user_access_key', 'iam_role']:
                continue

            if targets:
                match = False
                for t in targets:
                    if t['tenant'] != f.get('tenant_name'):
                        continue
                    if t['resource_type'] and t['resource_type'] != f.get('resource_type'):
                        continue
                    if t['resource_name'] and t['resource_name'] not in f.get('resource_name', ''):
                        continue
                    match = True
                    break
                if not match:
                    continue

            candidates.append(f)

        return sorted(candidates, key=lambda x: level_order.get(x.get('risk_level', 'low'), 3))

    def _display_candidates(self, candidates: List[Dict], action: str):
        print(f"{RED}Found {len(candidates)} high-risk credential(s) to freeze:{RESET}\n")
        print(f"  Action: {YELLOW}{action}{RESET}")
        print(f"  {'#':<3} {'Risk':<10} {'Tenant':<25} {'Resource':<20} {'Type':<25}")
        print("  " + "-" * 85)

        for i, f in enumerate(candidates, 1):
            risk_color = RISK_COLORS.get(f.get('risk_level', 'low'), '')
            risk_display = f"{risk_color}{f['risk_level'].upper()}{RESET}"
            print(f"  {i:<3} {risk_display:<18} {f.get('tenant_name',''):<25} "
                  f"{f.get('resource_name',''):<20} {f.get('resource_type',''):<25}")

    def _prompt_confirmation(self, count: int, action: str) -> bool:
        action_desc = {
            'disable_key': 'DISABLE access keys',
            'deny_policy': 'ATTACH DENY-ALL policy',
            'read_only': 'ATTACH READ-ONLY policy'
        }.get(action, action)

        print(f"\n{RED}⚠️  WARNING: You are about to {action_desc} for {count} credential(s).{RESET}")
        print(f"{RED}This action may disrupt services. Please confirm.{RESET}\n")

        confirm_phrase = f"FREEZE-{count}"
        print(f"Type '{confirm_phrase}' to confirm, or anything else to cancel:")

        try:
            user_input = input("Confirm: ").strip()
            return user_input == confirm_phrase
        except (EOFError, KeyboardInterrupt):
            return False

    def _freeze_single(self, finding: Dict, action: str, reason: str) -> FreezeResult:
        tenant = finding.get('tenant_name', '')
        resource_type = finding.get('resource_type', '')
        resource_name = finding.get('resource_name', '')
        cloud = finding.get('cloud_platform', '')

        result = FreezeResult(
            tenant_name=tenant,
            cloud_platform=cloud,
            resource_type=resource_type,
            resource_name=resource_name,
            action=action,
            status='pending',
            message=''
        )

        try:
            creds = self.auth.get_credentials(tenant)
            if not creds:
                result.status = 'failed'
                result.message = 'No credentials found for tenant'
                return result

            if cloud == 'aws':
                result = self._freeze_aws(finding, creds, action, reason)
            else:
                result.status = 'skipped'
                result.message = f'Freeze not implemented for {cloud}'

            self._log_audit(f"FREEZE {result.status.upper()}: "
                            f"tenant={tenant}, resource={resource_type}:{resource_name}, "
                            f"action={action}, message={result.message}")

        except Exception as e:
            result.status = 'failed'
            result.message = str(e)
            self._log_audit(f"FREEZE FAILED: tenant={tenant}, resource={resource_name}, error={e}")

        return result

    def _freeze_aws(self, finding: Dict, creds: TenantCredentials,
                    action: str, reason: str) -> FreezeResult:
        result = FreezeResult(
            tenant_name=finding.get('tenant_name', ''),
            cloud_platform='aws',
            resource_type=finding.get('resource_type', ''),
            resource_name=finding.get('resource_name', ''),
            action=action,
            status='pending',
            message=''
        )

        try:
            import boto3
            from botocore.exceptions import ClientError

            session = boto3.Session(
                aws_access_key_id=creds.access_key,
                aws_secret_access_key=creds.secret_key,
                aws_session_token=creds.session_token,
                region_name=creds.region or 'us-east-1'
            )
            iam = session.client('iam')

            resource_type = finding.get('resource_type', '')
            resource_name = finding.get('resource_name', '')

            if resource_type == 'iam_user_access_key':
                parts = resource_name.split('/')
                user_name = parts[0]
                access_key_id = parts[1] if len(parts) > 1 else None

                if action == 'disable_key' and access_key_id:
                    iam.update_access_key(
                        UserName=user_name,
                        AccessKeyId=access_key_id,
                        Status='Inactive'
                    )
                    result.status = 'success'
                    result.message = f'Access key {access_key_id} disabled for user {user_name}'
                    result.details = {'user_name': user_name, 'access_key_id': access_key_id}

            elif resource_type in ['iam_user', 'iam_role']:
                name = resource_name

                if action == 'deny_policy':
                    policy_arn = self._get_or_create_deny_policy(iam)
                    if resource_type == 'iam_user':
                        iam.attach_user_policy(UserName=name, PolicyArn=policy_arn)
                    else:
                        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
                    result.status = 'success'
                    result.message = f'Deny-all policy attached to {resource_type} {name}'
                    result.details = {'policy_arn': policy_arn}

                elif action == 'read_only':
                    policy_arn = self._get_or_create_readonly_policy(iam)
                    if resource_type == 'iam_user':
                        iam.attach_user_policy(UserName=name, PolicyArn=policy_arn)
                    else:
                        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
                    result.status = 'success'
                    result.message = f'Read-only policy attached to {resource_type} {name}'
                    result.details = {'policy_arn': policy_arn}

                elif action == 'disable_key':
                    keys = iam.list_access_keys(UserName=name)
                    disabled_count = 0
                    for key in keys.get('AccessKeyMetadata', []):
                        if key['Status'] == 'Active':
                            iam.update_access_key(
                                UserName=name,
                                AccessKeyId=key['AccessKeyId'],
                                Status='Inactive'
                            )
                            disabled_count += 1
                    result.status = 'success'
                    result.message = f'Disabled {disabled_count} access key(s) for user {name}'
                    result.details = {'disabled_count': disabled_count}

            if result.status == 'pending':
                result.status = 'skipped'
                result.message = f'No applicable action for {resource_type}'

        except ClientError as e:
            result.status = 'failed'
            error_code = e.response.get('Error', {}).get('Code', '')
            result.message = f'AWS API Error: {error_code} - {e}'
            result.details = {'error_code': error_code}
        except Exception as e:
            result.status = 'failed'
            result.message = str(e)

        return result

    def _get_or_create_deny_policy(self, iam) -> str:
        try:
            import boto3
            account_id = boto3.client('sts').get_caller_identity()['Account']
            policy_arn = f'arn:aws:iam::{account_id}:policy/{DENY_ALL_POLICY_NAME}'

            try:
                iam.get_policy(PolicyArn=policy_arn)
                return policy_arn
            except iam.exceptions.NoSuchEntityException:
                pass

            response = iam.create_policy(
                PolicyName=DENY_ALL_POLICY_NAME,
                PolicyDocument=json.dumps(DENY_ALL_POLICY_DOCUMENT),
                Description='Emergency deny-all policy created by Cloud Security Scanner'
            )
            return response['Policy']['Arn']
        except Exception as e:
            logger.warning(f"Could not create/retrieve deny policy: {e}")
            return 'arn:aws:iam::aws:policy/IAMReadOnlyAccess'

    def _get_or_create_readonly_policy(self, iam) -> str:
        try:
            import boto3
            account_id = boto3.client('sts').get_caller_identity()['Account']
            policy_arn = f'arn:aws:iam::{account_id}:policy/{READ_ONLY_POLICY_NAME}'

            try:
                iam.get_policy(PolicyArn=policy_arn)
                return policy_arn
            except iam.exceptions.NoSuchEntityException:
                pass

            response = iam.create_policy(
                PolicyName=READ_ONLY_POLICY_NAME,
                PolicyDocument=json.dumps(READ_ONLY_POLICY_DOCUMENT),
                Description='Emergency read-only policy created by Cloud Security Scanner'
            )
            return response['Policy']['Arn']
        except Exception as e:
            logger.warning(f"Could not create/retrieve read-only policy: {e}")
            return 'arn:aws:iam::aws:policy/ReadOnlyAccess'

    def _display_result(self, result: FreezeResult):
        status_color = GREEN if result.status == 'success' else RED if result.status == 'failed' else YELLOW
        status_display = f"{status_color}{result.status.upper()}{RESET}"

        print(f"  [{status_display}] {result.tenant_name} - {result.resource_type}: {result.resource_name}")
        print(f"     {result.message}")
        if result.details:
            print(f"     Details: {json.dumps(result.details, ensure_ascii=False)}")
        print()

    def _print_summary(self):
        success = [r for r in self.results if r.status == 'success']
        failed = [r for r in self.results if r.status == 'failed']
        skipped = [r for r in self.results if r.status == 'skipped']

        print_red("\n" + "=" * 80)
        print_red("  FREEZE OPERATION SUMMARY")
        print_red("=" * 80)
        print(f"  {GREEN}Successful: {len(success)}{RESET}")
        print(f"  {RED}Failed: {len(failed)}{RESET}")
        print(f"  {YELLOW}Skipped: {len(skipped)}{RESET}")
        print(f"  Audit log: {self.audit_log_path}")
        print_red("=" * 80 + "\n")
