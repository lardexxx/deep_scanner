"""
Report Generator for Vulnerability Scanner
Supports HTML, JSON, and XML output formats with detailed evidence
"""

import json
import xml.etree.ElementTree as ET
from xml.dom import minidom
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path

import logging


class Reporter:
    """Generate scan reports in various formats"""

    def __init__(self, output_file: str, format_type: str = "html"):
        """
        Initialize reporter

        Args:
            output_file: Path to output report file
            format_type: Report format (html, json, xml)
        """
        self.output_file = output_file
        self.format_type = format_type.lower()
        self.logger = logging.getLogger(__name__)

    def generate(self, target_url: str, xss_vulns: List[Dict],
                 sqli_vulns: List[Dict], csrf_vulns: List[Dict],
                 scan_stats: Optional[Dict] = None) -> str:
        """
        Generate report and save to file

        Returns:
            Path to generated report
        """
        if self.format_type == "html":
            content = self._generate_html(target_url, xss_vulns, sqli_vulns, csrf_vulns, scan_stats)
        elif self.format_type == "json":
            content = self._generate_json(target_url, xss_vulns, sqli_vulns, csrf_vulns, scan_stats)
        elif self.format_type == "xml":
            content = self._generate_xml(target_url, xss_vulns, sqli_vulns, csrf_vulns, scan_stats)
        else:
            raise ValueError(f"Unsupported format: {self.format_type}")

        # Write to file
        output_path = Path(self.output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(content)

        self.logger.info(f"Report saved to {output_path.absolute()}")
        return str(output_path.absolute())

    def _generate_html(self, target_url: str, xss_vulns: List[Dict],
                       sqli_vulns: List[Dict], csrf_vulns: List[Dict],
                       scan_stats: Optional[Dict]) -> str:
        """Generate HTML report"""

        total_vulns = len(xss_vulns) + len(sqli_vulns) + len(csrf_vulns)
        critical_count = sum(1 for v in xss_vulns + sqli_vulns + csrf_vulns
                             if v.get('type', '').startswith('SQLi') or v.get('type', '').startswith('XSS'))

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report - {target_url}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #f5f5f5;
            color: #333;
            line-height: 1.6;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }}
        .header h1 {{
            font-size: 28px;
            margin-bottom: 10px;
        }}
        .header p {{
            opacity: 0.9;
        }}
        .stats {{
            display: flex;
            justify-content: space-around;
            padding: 20px;
            background: #f8f9fa;
            border-bottom: 1px solid #e0e0e0;
        }}
        .stat-card {{
            text-align: center;
        }}
        .stat-number {{
            font-size: 32px;
            font-weight: bold;
            color: #667eea;
        }}
        .stat-label {{
            font-size: 14px;
            color: #666;
            margin-top: 5px;
        }}
        .content {{
            padding: 30px;
        }}
        .section {{
            margin-bottom: 40px;
        }}
        .section-title {{
            font-size: 24px;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 3px solid #667eea;
            display: inline-block;
        }}
        .vuln-card {{
            background: #fff;
            border: 1px solid #e0e0e0;
            border-radius: 8px;
            margin-bottom: 20px;
            overflow: hidden;
            transition: box-shadow 0.3s;
        }}
        .vuln-card:hover {{
            box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        }}
        .vuln-header {{
            padding: 15px 20px;
            background: #fafafa;
            border-bottom: 1px solid #e0e0e0;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .vuln-type {{
            font-weight: bold;
            font-size: 16px;
        }}
        .severity {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: bold;
        }}
        .severity-critical {{ background: #dc3545; color: white; }}
        .severity-high {{ background: #fd7e14; color: white; }}
        .severity-medium {{ background: #ffc107; color: #333; }}
        .severity-low {{ background: #28a745; color: white; }}
        .vuln-details {{
            padding: 20px;
            display: none;
            background: white;
            border-top: 1px solid #e0e0e0;
        }}
        .vuln-details.show {{
            display: block;
        }}
        .detail-row {{
            margin-bottom: 12px;
        }}
        .detail-label {{
            font-weight: bold;
            color: #555;
            min-width: 120px;
            display: inline-block;
        }}
        .detail-value {{
            font-family: 'Courier New', monospace;
            background: #f5f5f5;
            padding: 8px;
            border-radius: 4px;
            word-break: break-all;
            margin-top: 5px;
        }}
        .proof {{
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 10px;
            margin-top: 10px;
        }}
        .empty-state {{
            text-align: center;
            padding: 40px;
            color: #999;
        }}
        footer {{
            background: #f8f9fa;
            padding: 20px;
            text-align: center;
            color: #666;
            font-size: 12px;
            border-top: 1px solid #e0e0e0;
        }}
        @media (max-width: 768px) {{
            .container {{
                margin: 0;
                border-radius: 0;
            }}
            .stats {{
                flex-wrap: wrap;
            }}
            .stat-card {{
                flex: 1;
                min-width: 100px;
            }}
        }}
    </style>
    <script>
        function toggleDetails(id) {{
            const elem = document.getElementById(id);
            if (elem.classList.contains('show')) {{
                elem.classList.remove('show');
            }} else {{
                elem.classList.add('show');
            }}
        }}
    </script>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Vulnerability Scan Report</h1>
            <p><strong>Target:</strong> {target_url}</p>
            <p><strong>Scan Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>

        <div class="stats">
            <div class="stat-card">
                <div class="stat-number">{len(xss_vulns)}</div>
                <div class="stat-label">XSS Vulnerabilities</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{len(sqli_vulns)}</div>
                <div class="stat-label">SQLi Vulnerabilities</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{len(csrf_vulns)}</div>
                <div class="stat-label">CSRF Vulnerabilities</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{total_vulns}</div>
                <div class="stat-label">Total Issues</div>
            </div>
        </div>

        <div class="content">
            <div class="section">
                <h2 class="section-title">🐞 XSS Vulnerabilities ({len(xss_vulns)})</h2>
                {self._render_vuln_list(xss_vulns, 'xss') if xss_vulns else '<div class="empty-state">✅ No XSS vulnerabilities found</div>'}
            </div>

            <div class="section">
                <h2 class="section-title">💉 SQL Injection Vulnerabilities ({len(sqli_vulns)})</h2>
                {self._render_vuln_list(sqli_vulns, 'sqli') if sqli_vulns else '<div class="empty-state">✅ No SQL injection vulnerabilities found</div>'}
            </div>

            <div class="section">
                <h2 class="section-title">🔑 CSRF Vulnerabilities ({len(csrf_vulns)})</h2>
                {self._render_vuln_list(csrf_vulns, 'csrf') if csrf_vulns else '<div class="empty-state">✅ No CSRF vulnerabilities found</div>'}
            </div>
        </div>

        <footer>
            Generated by XSS/SQLi/CSRF Vulnerability Scanner | <strong>Disclaimer:</strong> Only scan systems you own or have permission to test.
        </footer>
    </div>
</body>
</html>"""
        return html

    def _render_vuln_list(self, vulns: List[Dict], prefix: str) -> str:
        """Render list of vulnerabilities as HTML"""
        html_parts = []
        for idx, vuln in enumerate(vulns):
            vuln_id = f"{prefix}_{idx}"
            severity = self._get_severity(vuln.get('type', ''))

            html_parts.append(f'''
            <div class="vuln-card">
                <div class="vuln-header" onclick="toggleDetails('{vuln_id}')">
                    <span class="vuln-type">{vuln.get('type', 'Unknown')}</span>
                    <span class="severity severity-{severity}">{severity.upper()}</span>
                </div>
                <div class="vuln-details" id="{vuln_id}">
                    <div class="detail-row">
                        <span class="detail-label">📍 URL:</span>
                        <div class="detail-value">{vuln.get('url', 'N/A')}</div>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">🔧 Parameter:</span>
                        <div class="detail-value">{vuln.get('parameter', 'N/A')}</div>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">📦 Payload:</span>
                        <div class="detail-value">{vuln.get('payload', 'N/A')}</div>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">📝 Method:</span>
                        <div class="detail-value">{vuln.get('method', 'N/A')}</div>
                    </div>
                    <div class="proof">
                        <strong>🔍 Proof:</strong> {vuln.get('proof', 'No proof provided')}
                    </div>
                </div>
            </div>
            ''')
        return ''.join(html_parts)

    def _get_severity(self, vuln_type: str) -> str:
        """Determine severity based on vulnerability type"""
        vuln_lower = vuln_type.lower()
        if 'sqli' in vuln_lower or 'critical' in vuln_lower:
            return 'critical'
        elif 'xss' in vuln_lower:
            return 'high'
        elif 'csrf' in vuln_lower:
            return 'medium'
        else:
            return 'low'

    def _generate_json(self, target_url: str, xss_vulns: List[Dict],
                       sqli_vulns: List[Dict], csrf_vulns: List[Dict],
                       scan_stats: Optional[Dict]) -> str:
        """Generate JSON report"""
        report = {
            "scan_info": {
                "target": target_url,
                "timestamp": datetime.now().isoformat(),
                "scanner": "XSS/SQLi/CSRF Vulnerability Scanner",
                "stats": scan_stats or {}
            },
            "vulnerabilities": {
                "xss": xss_vulns,
                "sqli": sqli_vulns,
                "csrf": csrf_vulns
            },
            "summary": {
                "total": len(xss_vulns) + len(sqli_vulns) + len(csrf_vulns),
                "xss_count": len(xss_vulns),
                "sqli_count": len(sqli_vulns),
                "csrf_count": len(csrf_vulns)
            }
        }
        return json.dumps(report, indent=2, ensure_ascii=False)

    def _generate_xml(self, target_url: str, xss_vulns: List[Dict],
                      sqli_vulns: List[Dict], csrf_vulns: List[Dict],
                      scan_stats: Optional[Dict]) -> str:
        """Generate XML report"""
        root = ET.Element("scan_report")

        # Scan info
        scan_info = ET.SubElement(root, "scan_info")
        ET.SubElement(scan_info, "target").text = target_url
        ET.SubElement(scan_info, "timestamp").text = datetime.now().isoformat()
        ET.SubElement(scan_info, "scanner").text = "XSS/SQLi/CSRF Vulnerability Scanner"

        # Vulnerabilities
        vulns_root = ET.SubElement(root, "vulnerabilities")

        for vuln_list, name in [(xss_vulns, "xss"), (sqli_vulns, "sqli"), (csrf_vulns, "csrf")]:
            category = ET.SubElement(vulns_root, name)
            for vuln in vuln_list:
                vuln_elem = ET.SubElement(category, "vulnerability")
                for key, value in vuln.items():
                    if value is not None:
                        elem = ET.SubElement(vuln_elem, key.replace(' ', '_'))
                        elem.text = str(value)

        # Summary
        summary = ET.SubElement(root, "summary")
        ET.SubElement(summary, "total").text = str(len(xss_vulns) + len(sqli_vulns) + len(csrf_vulns))
        ET.SubElement(summary, "xss_count").text = str(len(xss_vulns))
        ET.SubElement(summary, "sqli_count").text = str(len(sqli_vulns))
        ET.SubElement(summary, "csrf_count").text = str(len(csrf_vulns))

        # Pretty print XML
        xml_str = ET.tostring(root, encoding='unicode')
        dom = minidom.parseString(xml_str)
        return dom.toprettyxml(indent="  ")