#!/usr/bin/env python3
import json
import csv
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


RISK_COLORS = {
    'critical': '\033[91m',
    'high': '\033[93m',
    'medium': '\033[93m',
    'low': '\033[92m',
    'reset': '\033[0m'
}

RISK_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}


class Reporter:
    def __init__(self, findings: List[Dict[str, Any]]):
        self.findings = findings
        self.level_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}

    def generate_report(self, format_type: str = 'table', min_risk_level: str = 'medium') -> str:
        filtered = self._filter_by_risk_level(min_risk_level)
        sorted_findings = self._sort_by_risk(filtered)

        if format_type == 'json':
            return self._generate_json(sorted_findings)
        elif format_type == 'csv':
            return self._generate_csv(sorted_findings)
        else:
            return self._generate_table(sorted_findings)

    def _filter_by_risk_level(self, min_level: str) -> List[Dict]:
        min_priority = self.level_order.get(min_level.lower(), 2)
        return [
            f for f in self.findings
            if self.level_order.get(f.get('risk_level', 'low'), 3) <= min_priority
        ]

    def _sort_by_risk(self, findings: List[Dict]) -> List[Dict]:
        return sorted(
            findings,
            key=lambda x: self.level_order.get(x.get('risk_level', 'low'), 3)
        )

    def _colorize_risk(self, risk_level: str, use_color: bool = True) -> str:
        if not use_color:
            return risk_level.upper()
        color = RISK_COLORS.get(risk_level.lower(), '')
        reset = RISK_COLORS['reset']
        return f"{color}{risk_level.upper()}{reset}"

    def _get_terminal_width(self) -> int:
        try:
            import shutil
            return shutil.get_terminal_size().columns
        except Exception:
            return 120

    def _generate_table(self, findings: List[Dict], use_colors: bool = True) -> str:
        if not findings:
            return "No security findings found matching the criteria."

        width = self._get_terminal_width()
        lines = []

        title = "CLOUD SECURITY SCAN REPORT"
        lines.append("=" * width)
        lines.append(title.center(width))
        lines.append("=" * width)
        lines.append(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append(f"Total Findings: {len(findings)}")
        lines.append("")

        by_cloud = {}
        for f in findings:
            cloud = f.get('cloud_platform', 'unknown')
            if cloud not in by_cloud:
                by_cloud[cloud] = []
            by_cloud[cloud].append(f)

        for cloud, cloud_findings in by_cloud.items():
            cloud_title = f"[{cloud.upper()} - {len(cloud_findings)} findings"
            lines.append(cloud_title)
            lines.append("-" * width)
            lines.append("")

            for i, finding in enumerate(cloud_findings, 1):
                risk = self._colorize_risk(finding.get('risk_level', 'low'), use_colors)
                lines.append(f"  #{i} [{risk}] {finding.get('finding_type', 'unknown')}")
                lines.append(f"     Resource: {finding.get('resource_type', '')} - {finding.get('resource_name', '')}")
                lines.append(f"     Tenant: {finding.get('tenant_name', '')}")
                lines.append(f"     Description: {finding.get('description', '')}")
                lines.append(f"     Recommendation: {finding.get('recommendation', '')}")

                details = finding.get('details', {})
                if details:
                    details_str = json.dumps(details, ensure_ascii=False)
                    if len(details_str) > 80:
                        details_str = details_str[:77] + '...'
                    lines.append(f"     Details: {details_str}")

                lines.append("")

        lines.append("=" * width)

        summary = self._generate_summary_table(findings)
        lines.append(summary)
        lines.append("=" * width)

        return "\n".join(lines)

    def _generate_summary_table(self, findings: List[Dict]) -> str:
        by_risk = {}
        by_cloud = {}
        by_type = {}

        for f in findings:
            risk = f.get('risk_level', 'low')
            cloud = f.get('cloud_platform', 'unknown')
            ftype = f.get('finding_type', 'unknown')

            by_risk[risk] = by_risk.get(risk, 0) + 1
            by_cloud[cloud] = by_cloud.get(cloud, 0) + 1
            by_type[ftype] = by_type.get(ftype, 0) + 1

        lines = []
        lines.append("\nSUMMARY BY RISK LEVEL")
        lines.append("-" * 40)
        for risk in ['critical', 'high', 'medium', 'low']:
            if risk in by_risk:
                lines.append(f"  {self._colorize_risk(risk)}: {by_risk[risk]}")

        lines.append("\nSUMMARY BY CLOUD PLATFORM")
        lines.append("-" * 40)
        for cloud, count in sorted(by_cloud.items()):
            lines.append(f"  {cloud.upper()}: {count}")

        lines.append("\nTOP FINDING TYPES")
        lines.append("-" * 40)
        sorted_types = sorted(by_type.items(), key=lambda x: x[1], reverse=True)[:5]
        for ftype, count in sorted_types:
            lines.append(f"  {ftype}: {count}")

        return "\n".join(lines)

    def _generate_json(self, findings: List[Dict], pretty: bool = True) -> str:
        report = {
            'report_metadata': {
                'generated_at': datetime.utcnow().isoformat() + 'Z',
                'total_findings': len(findings),
                'scan_summary': self._get_scan_summary(findings)
            },
            'findings': findings
        }

        if pretty:
            return json.dumps(report, indent=2, ensure_ascii=False)
        return json.dumps(report, ensure_ascii=False)

    def _get_scan_summary(self, findings: List[Dict]) -> Dict[str, Any]:
        by_risk = {}
        by_cloud = {}
        by_tenant = {}

        for f in findings:
            risk = f.get('risk_level', 'low')
            cloud = f.get('cloud_platform', 'unknown')
            tenant = f.get('tenant_name', 'unknown')

            by_risk[risk] = by_risk.get(risk, 0) + 1
            by_cloud[cloud] = by_cloud.get(cloud, 0) + 1
            by_tenant[tenant] = by_tenant.get(tenant, 0) + 1

        return {
            'by_risk_level': dict(sorted(by_risk.items(), key=lambda x: RISK_ORDER.get(x[0], 999))),
            'by_cloud_platform': by_cloud,
            'by_tenant': by_tenant
        }

    def _generate_csv(self, findings: List[Dict]) -> str:
        import io

        output = io.StringIO()
        fieldnames = [
            'tenant_name',
            'cloud_platform',
            'resource_type',
            'resource_name',
            'risk_level',
            'finding_type',
            'description',
            'recommendation',
            'details',
            'timestamp'
        ]

        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()

        for finding in findings:
            row = {k: finding.get(k, '') for k in fieldnames}
            details = finding.get('details', {})
            if details:
                row['details'] = json.dumps(details, ensure_ascii=False)
            writer.writerow(row)

        return output.getvalue()

    def generate_markdown(self, findings: Optional[List[Dict]] = None) -> str:
        data = findings if findings is not None else self.findings
        sorted_findings = self._sort_by_risk(data)

        lines = []
        lines.append("# Cloud Security Scan Report")
        lines.append("")
        lines.append(f"**Generated:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append(f"**Total Findings:** {len(sorted_findings)}")
        lines.append("")

        lines.append("## Summary")
        lines.append("")
        lines.append("| Risk Level | Count |")
        lines.append("|------------|-------|")

        summary = self._get_scan_summary(sorted_findings)
        for risk in ['critical', 'high', 'medium', 'low']:
            count = summary['by_risk_level'].get(risk, 0)
            lines.append(f"| {risk.upper()} | {count} |")
        lines.append("")

        lines.append("## Findings")
        lines.append("")

        for i, finding in enumerate(sorted_findings, 1):
            risk = finding.get('risk_level', 'low')
            lines.append(f"### {i}. [{risk.upper()}] {finding.get('finding_type')}")
            lines.append("")
            lines.append(f"- **Tenant:** {finding.get('tenant_name')}")
            lines.append(f"- **Cloud:** {finding.get('cloud_platform')}")
            lines.append(f"- **Resource:** {finding.get('resource_type')} - {finding.get('resource_name')}")
            lines.append(f"- **Description:** {finding.get('description')}")
            lines.append(f"- **Recommendation:** {finding.get('recommendation')}")

            details = finding.get('details', {})
            if details:
                lines.append(f"- **Details:**")
                lines.append("  ```json")
                lines.append(f"  {json.dumps(details, indent=2)}")
                lines.append("  ```")
            lines.append("")

        return "\n".join(lines)
