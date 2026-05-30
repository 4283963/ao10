#!/usr/bin/env python3
import os
import configparser
import json
import yaml
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Any
from enum import Enum

logger = logging.getLogger(__name__)


class CloudPlatform(Enum):
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    ALIYUN = "aliyun"


@dataclass
class TenantCredentials:
    tenant_name: str
    cloud_platform: str
    access_key: Optional[str] = None
    secret_key: Optional[str] = None
    session_token: Optional[str] = None
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    subscription_id: Optional[str] = None
    project_id: Optional[str] = None
    service_account_key: Optional[Dict] = None
    region: Optional[str] = None
    source_file: Optional[str] = None

    def __repr__(self) -> str:
        return f"TenantCredentials(tenant='{self.tenant_name}', cloud='{self.cloud_platform}', keys=***)"

    def __str__(self) -> str:
        return self.__repr__()


class CloudAuth:
    def __init__(self, config_path: Optional[str] = None):
        self.credentials: Dict[str, TenantCredentials] = {}
        self.config_path = config_path
        self._load_credentials()

    def _load_credentials(self):
        if self.config_path:
            self._load_from_config_file(self.config_path)
        else:
            self._load_from_standard_locations()

    def _load_from_standard_locations(self):
        home = Path.home()

        self._load_aws_credentials(home)
        self._load_azure_credentials(home)
        self._load_gcp_credentials(home)
        self._load_aliyun_credentials(home)

        config_files = [
            home / ".cloudsec" / "credentials.yaml",
            home / ".cloudsec" / "credentials.yml",
            home / ".cloudsec" / "config.yaml",
            Path.cwd() / "credentials.yaml",
            Path.cwd() / "config.yaml",
        ]

        for config_file in config_files:
            if config_file.exists():
                self._load_yaml_config(config_file)

        if not self.credentials:
            logger.warning("No cloud credentials found in standard locations")

    def _load_aws_credentials(self, home: Path):
        aws_creds_file = home / ".aws" / "credentials"
        aws_config_file = home / ".aws" / "config"

        if aws_creds_file.exists():
            config = configparser.ConfigParser()
            config.read(aws_creds_file)

            for section in config.sections():
                if section.startswith("profile "):
                    tenant_name = section.replace("profile ", "")
                else:
                    tenant_name = "default" if section == "default" else section

                creds = TenantCredentials(
                    tenant_name=f"aws_{tenant_name}",
                    cloud_platform="aws",
                    access_key=config[section].get("aws_access_key_id"),
                    secret_key=config[section].get("aws_secret_access_key"),
                    session_token=config[section].get("aws_session_token"),
                    source_file=str(aws_creds_file)
                )

                if aws_config_file.exists():
                    cfg = configparser.ConfigParser()
                    cfg.read(aws_config_file)
                    cfg_section = f"profile {tenant_name}" if tenant_name != "default" else "default"
                    if cfg_section in cfg:
                        creds.region = cfg[cfg_section].get("region")

                if creds.access_key and creds.secret_key:
                    self.credentials[creds.tenant_name] = creds
                    logger.debug(f"Loaded AWS credentials for tenant: {creds.tenant_name}")

    def _load_azure_credentials(self, home: Path):
        azure_creds_file = home / ".azure" / "config"

        if azure_creds_file.exists():
            try:
                with open(azure_creds_file, 'r') as f:
                    content = f.read()
                    if content.strip():
                        if content.lstrip().startswith('['):
                            config = configparser.ConfigParser()
                            config.read(azure_creds_file)

                            for section in config.sections():
                                tenant_name = section
                                creds = TenantCredentials(
                                    tenant_name=f"azure_{tenant_name}",
                                    cloud_platform="azure",
                                    subscription_id=config[section].get("subscription"),
                                    tenant_id=config[section].get("tenant"),
                                    source_file=str(azure_creds_file)
                                )
                                self.credentials[creds.tenant_name] = creds
                                logger.debug(f"Loaded Azure config for tenant: {creds.tenant_name}")
            except Exception as e:
                logger.debug(f"Error reading Azure config: {e}")

        env_vars = [
            ("AZURE_CLIENT_ID", "client_id"),
            ("AZURE_CLIENT_SECRET", "client_secret"),
            ("AZURE_TENANT_ID", "tenant_id"),
            ("AZURE_SUBSCRIPTION_ID", "subscription_id"),
        ]

        azure_env = {key: os.environ.get(var) for var, key in env_vars}
        if any(azure_env.values()):
            creds = TenantCredentials(
                tenant_name="azure_env",
                cloud_platform="azure",
                client_id=azure_env.get("client_id"),
                client_secret=azure_env.get("client_secret"),
                tenant_id=azure_env.get("tenant_id"),
                subscription_id=azure_env.get("subscription_id"),
                source_file="environment"
            )
            self.credentials[creds.tenant_name] = creds
            logger.debug("Loaded Azure credentials from environment variables")

    def _load_gcp_credentials(self, home: Path):
        gcp_creds_file = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
        if gcp_creds_file and Path(gcp_creds_file).exists():
            try:
                with open(gcp_creds_file, 'r') as f:
                    sa_key = json.load(f)
                creds = TenantCredentials(
                    tenant_name=f"gcp_{sa_key.get('project_id', 'env')}",
                    cloud_platform="gcp",
                    project_id=sa_key.get("project_id"),
                    service_account_key=sa_key,
                    source_file=gcp_creds_file
                )
                self.credentials[creds.tenant_name] = creds
                logger.debug(f"Loaded GCP credentials for project: {creds.tenant_name}")
            except Exception as e:
                logger.debug(f"Error reading GCP credentials: {e}")

        gcp_config_dir = home / ".config" / "gcloud"
        gcp_creds_dir = gcp_config_dir / "legacy_credentials"
        if gcp_creds_dir.exists():
            for user_dir in gcp_creds_dir.iterdir():
                creds_file = user_dir / "credentials.json"
                if creds_file.exists():
                    try:
                        with open(creds_file, 'r') as f:
                            creds_data = json.load(f)
                        tenant_name = f"gcp_{user_dir.name.replace('@', '_').replace('.', '_')}"
                        creds = TenantCredentials(
                            tenant_name=tenant_name,
                            cloud_platform="gcp",
                            service_account_key=creds_data,
                            source_file=str(creds_file)
                        )
                        self.credentials[creds.tenant_name] = creds
                        logger.debug(f"Loaded GCP credentials for: {tenant_name}")
                    except Exception as e:
                        logger.debug(f"Error reading GCP user credentials: {e}")

    def _load_aliyun_credentials(self, home: Path):
        aliyun_creds_file = home / ".aliyun" / "config.json"
        if aliyun_creds_file.exists():
            try:
                with open(aliyun_creds_file, 'r') as f:
                    config = json.load(f)
                profiles = config.get("profiles", {})
                for profile_name, profile_data in profiles.items():
                    creds = TenantCredentials(
                        tenant_name=f"aliyun_{profile_name}",
                        cloud_platform="aliyun",
                        access_key=profile_data.get("access_key_id"),
                        secret_key=profile_data.get("access_key_secret"),
                        region=profile_data.get("region"),
                        source_file=str(aliyun_creds_file)
                    )
                    if creds.access_key and creds.secret_key:
                        self.credentials[creds.tenant_name] = creds
                        logger.debug(f"Loaded Alibaba Cloud credentials for: {creds.tenant_name}")
            except Exception as e:
                logger.debug(f"Error reading Alibaba Cloud credentials: {e}")

        aliyun_env_key = os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_ID")
        aliyun_env_secret = os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
        if aliyun_env_key and aliyun_env_secret:
            creds = TenantCredentials(
                tenant_name="aliyun_env",
                cloud_platform="aliyun",
                access_key=aliyun_env_key,
                secret_key=aliyun_env_secret,
                region=os.environ.get("ALIBABA_CLOUD_REGION"),
                source_file="environment"
            )
            self.credentials[creds.tenant_name] = creds
            logger.debug("Loaded Alibaba Cloud credentials from environment variables")

    def _load_from_config_file(self, config_path: str):
        path = Path(config_path)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")

        suffix = path.suffix.lower()
        if suffix in ('.yaml', '.yml'):
            self._load_yaml_config(path)
        elif suffix == '.json':
            self._load_json_config(path)
        else:
            raise ValueError(f"Unsupported config file format: {suffix}")

    def _load_yaml_config(self, path: Path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)

            if not config or 'tenants' not in config:
                logger.warning(f"No tenants configuration found in {path}")
                return

            for tenant_config in config['tenants']:
                tenant_name = tenant_config.get('name')
                cloud_platform = tenant_config.get('cloud_platform', '').lower()

                if not tenant_name or not cloud_platform:
                    continue

                creds = TenantCredentials(
                    tenant_name=tenant_name,
                    cloud_platform=cloud_platform,
                    source_file=str(path)
                )

                for key in ['access_key', 'secret_key', 'session_token', 'tenant_id',
                            'client_id', 'client_secret', 'subscription_id',
                            'project_id', 'region']:
                    if key in tenant_config:
                        setattr(creds, key, tenant_config[key])

                if 'service_account_key' in tenant_config:
                    sa_key = tenant_config['service_account_key']
                    if isinstance(sa_key, str) and Path(sa_key).exists():
                        with open(sa_key, 'r') as sf:
                            creds.service_account_key = json.load(sf)
                    elif isinstance(sa_key, dict):
                        creds.service_account_key = sa_key

                self.credentials[tenant_name] = creds
                logger.debug(f"Loaded credentials for tenant: {tenant_name}")

        except Exception as e:
            logger.error(f"Error loading YAML config: {e}")
            raise

    def _load_json_config(self, path: Path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                config = json.load(f)

            for tenant_name, tenant_config in config.items():
                cloud_platform = tenant_config.get('cloud_platform', '').lower()
                if cloud_platform:
                    creds = TenantCredentials(
                        tenant_name=tenant_name,
                        cloud_platform=cloud_platform,
                        source_file=str(path),
                        **{k: v for k, v in tenant_config.items()
                           if k in ['access_key', 'secret_key', 'session_token',
                                    'tenant_id', 'client_id', 'client_secret',
                                    'subscription_id', 'project_id', 'region']}
                    )
                    self.credentials[tenant_name] = creds
                    logger.debug(f"Loaded credentials for tenant: {tenant_name}")

        except Exception as e:
            logger.error(f"Error loading JSON config: {e}")
            raise

    def get_credentials(self, tenant_name: str) -> Optional[TenantCredentials]:
        return self.credentials.get(tenant_name)

    def get_all_tenants(self) -> List[str]:
        return sorted(self.credentials.keys())

    def get_tenants_by_cloud(self, cloud_platform: str) -> List[str]:
        cloud = cloud_platform.lower()
        return [name for name, creds in self.credentials.items()
                if creds.cloud_platform == cloud]

    def validate_credentials(self, tenant_name: str) -> bool:
        creds = self.get_credentials(tenant_name)
        if not creds:
            return False

        platform = creds.cloud_platform
        if platform == 'aws':
            return bool(creds.access_key and creds.secret_key)
        elif platform == 'azure':
            return bool(creds.client_id and creds.client_secret and creds.tenant_id)
        elif platform == 'gcp':
            return bool(creds.service_account_key or creds.project_id)
        elif platform == 'aliyun':
            return bool(creds.access_key and creds.secret_key)

        return False

    def __repr__(self) -> str:
        return f"CloudAuth(tenants={list(self.credentials.keys())})"
