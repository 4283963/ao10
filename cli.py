#!/usr/bin/env python3
import argparse
import sys
import logging
from typing import Optional

from auth import CloudAuth, TenantCredentials
from scanner import SecurityScanner, FreezeEngine
from reporter import Reporter

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stderr)]
)
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(
        description='Cloud Security Configuration Scanner - Scan multi-tenant cloud environments for security risks',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --tenant all --level high
  %(prog)s --tenant tenant1,tenant2 --level medium --output json
  %(prog)s --cloud aws,azure --output table
  %(prog)s --config /path/to/credentials.yaml
        """
    )

    parser.add_argument(
        '--tenant', '-t',
        type=str,
        default='all',
        help='Tenant(s) to scan, comma-separated (default: all)'
    )

    parser.add_argument(
        '--level', '-l',
        type=str,
        choices=['low', 'medium', 'high', 'critical'],
        default='medium',
        help='Minimum risk level to report (default: medium)'
    )

    parser.add_argument(
        '--cloud', '-c',
        type=str,
        default='aws,azure,gcp,aliyun',
        help='Cloud platforms to scan, comma-separated (default: aws,azure,gcp,aliyun)'
    )

    parser.add_argument(
        '--output', '-o',
        type=str,
        choices=['table', 'json', 'csv'],
        default='table',
        help='Output format (default: table)'
    )

    parser.add_argument(
        '--config', '-f',
        type=str,
        default=None,
        help='Path to credentials config file (default: search standard locations)'
    )

    parser.add_argument(
        '--threads', '-n',
        type=int,
        default=5,
        help='Number of concurrent threads (default: 5)'
    )

    parser.add_argument(
        '--outfile', '-O',
        type=str,
        default=None,
        help='Write output to file instead of stdout'
    )

    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose output'
    )

    parser.add_argument(
        '--list-tenants',
        action='store_true',
        help='List configured tenants and exit'
    )

    freeze_group = parser.add_argument_group('Freeze Options (Emergency Response)')
    freeze_group.add_argument(
        '--freeze',
        action='store_true',
        help='Enable emergency freeze mode - disable high-risk credentials after scan'
    )
    freeze_group.add_argument(
        '--freeze-level',
        type=str,
        choices=['high', 'critical'],
        default='critical',
        help='Minimum risk level to trigger freeze (default: critical)'
    )
    freeze_group.add_argument(
        '--freeze-action',
        type=str,
        choices=['disable_key', 'deny_policy', 'read_only'],
        default='disable_key',
        help='Action to take on high-risk credentials (default: disable_key)'
    )
    freeze_group.add_argument(
        '--freeze-target',
        type=str,
        default=None,
        help='Specific resource to freeze (tenant:resource_type:resource_name), comma-separated'
    )
    freeze_group.add_argument(
        '--dry-run',
        action='store_true',
        help='Show what would be frozen without actually making changes'
    )
    freeze_group.add_argument(
        '--yes',
        action='store_true',
        help='Auto-confirm freeze actions without interactive prompt'
    )
    freeze_group.add_argument(
        '--freeze-reason',
        type=str,
        default='Emergency security response - excessive permissions detected',
        help='Reason for the freeze action (for audit log)'
    )
    freeze_group.add_argument(
        '--audit-log',
        type=str,
        default='freeze_audit.log',
        help='Path to audit log file for freeze actions'
    )

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    try:
        auth = CloudAuth(config_path=args.config)

        if args.list_tenants:
            print_configured_tenants(auth)
            return

        tenants = parse_tenants(args.tenant, auth)
        clouds = parse_clouds(args.cloud)

        logger.info(f"Starting security scan for {len(tenants)} tenant(s) across {len(clouds)} cloud(s)")
        logger.debug(f"Tenants: {tenants}")
        logger.debug(f"Clouds: {clouds}")
        logger.debug(f"Risk level threshold: {args.level}")

        scanner = SecurityScanner(
            auth=auth,
            tenants=tenants,
            clouds=clouds,
            max_workers=args.threads,
            risk_level_threshold=args.level
        )

        findings = scanner.scan()

        reporter = Reporter(findings)
        output = reporter.generate_report(
            format_type=args.output,
            min_risk_level=args.level
        )

        write_output(output, args.outfile, args.output)

        print_summary(findings, args.level)

        if args.freeze:
            freeze_engine = FreezeEngine(
                auth=auth,
                audit_log_path=args.audit_log,
                dry_run=args.dry_run
            )

            freeze_targets = None
            if args.freeze_target:
                freeze_targets = parse_freeze_targets(args.freeze_target)

            freeze_engine.execute_freeze(
                findings=findings,
                min_risk_level=args.freeze_level,
                action=args.freeze_action,
                reason=args.freeze_reason,
                auto_confirm=args.yes,
                targets=freeze_targets
            )

    except Exception as e:
        logger.error(f"Error: {str(e)}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


def parse_tenants(tenant_arg: str, auth: CloudAuth) -> list:
    all_tenants = auth.get_all_tenants()
    if tenant_arg.lower() == 'all':
        return all_tenants

    specified = [t.strip() for t in tenant_arg.split(',') if t.strip()]
    valid_tenants = []

    for t in specified:
        if t in all_tenants:
            valid_tenants.append(t)
        else:
            logger.warning(f"Tenant '{t}' not found in configuration, skipping")

    if not valid_tenants:
        raise ValueError("No valid tenants specified for scanning")

    return valid_tenants


def parse_clouds(cloud_arg: str) -> list:
    valid_clouds = {'aws', 'azure', 'gcp', 'aliyun'}
    specified = [c.strip().lower() for c in cloud_arg.split(',') if c.strip()]
    result = [c for c in specified if c in valid_clouds]

    if not result:
        raise ValueError(f"No valid cloud platforms specified. Valid options: {', '.join(valid_clouds)}")

    return result


def print_configured_tenants(auth: CloudAuth):
    tenants = auth.get_all_tenants()
    print("\nConfigured Tenants:")
    print("=" * 60)
    print(f"{'Tenant Name':<20} {'Cloud Platform':<15} {'Credentials File':<25}")
    print("-" * 60)

    for tenant in tenants:
        creds = auth.get_credentials(tenant)
        if creds:
            print(f"{tenant:<20} {creds.cloud_platform:<15} {creds.source_file or 'N/A':<25}")

    print(f"\nTotal: {len(tenants)} tenant(s)")


def write_output(output: str, outfile: Optional[str], format_type: str):
    if outfile:
        with open(outfile, 'w', encoding='utf-8') as f:
            f.write(output)
        logger.info(f"Report written to {outfile}")
    else:
        print(output)


def print_summary(findings: list, min_level: str):
    level_order = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
    threshold = level_order.get(min_level, 2)

    filtered = [f for f in findings if level_order.get(f['risk_level'], 1) >= threshold]

    print(f"\n{'='*60}")
    print(f"Scan Summary:")
    print(f"  Total findings: {len(findings)}")
    print(f"  Findings above threshold ({min_level}): {len(filtered)}")

    by_level = {}
    for f in findings:
        lvl = f.get('risk_level', 'low')
        by_level[lvl] = by_level.get(lvl, 0) + 1

    for level in ['critical', 'high', 'medium', 'low']:
        if level in by_level:
            print(f"  - {level.upper()}: {by_level[level]}")

    print(f"{'='*60}\n")


def parse_freeze_targets(target_arg: str) -> list:
    targets = []
    for t in target_arg.split(','):
        t = t.strip()
        if not t:
            continue
        parts = t.split(':')
        if len(parts) >= 3:
            targets.append({
                'tenant': parts[0],
                'resource_type': parts[1],
                'resource_name': ':'.join(parts[2:])
            })
        elif len(parts) == 2:
            targets.append({
                'tenant': parts[0],
                'resource_type': parts[1],
                'resource_name': None
            })
        else:
            targets.append({
                'tenant': parts[0],
                'resource_type': None,
                'resource_name': None
            })
    return targets


if __name__ == '__main__':
    main()
