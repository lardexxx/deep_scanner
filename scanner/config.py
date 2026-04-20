"""
Configuration management for the vulnerability scanner
Supports CLI arguments, config file (YAML/JSON), and defaults
"""

import argparse
import json
import yaml
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from pathlib import Path


@dataclass
class Config:
    """Main configuration class for the scanner"""

    # Target
    target_url: str = ""

    # Crawling
    max_depth: int = 1
    max_pages: int = 5
    same_domain_only: bool = True
    respect_robots: bool = True
    crawl_delay: float = 0.5

    # Browser
    headless: bool = True
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    proxy: Optional[str] = None
    timeout: int = 30000  # milliseconds
    max_contexts: int = 5

    # Payload files
    xss_payloads_file: str = "payloads/xss.txt"
    sqli_error_payloads_file: str = "payloads/sqli_error.txt"
    sqli_time_payloads_file: str = "payloads/sqli_time.txt"

    # Testing
    sql_timeout: int = 5  # seconds for time-based detection
    sql_concurrent: int = 5  # concurrent SQLi tests
    csrf_token_patterns: List[str] = field(default_factory=lambda: [
        'csrf', 'token', 'authenticity_token', '_token', 'xsrf',
        'csrfmiddlewaretoken', 'csrf-token', 'x-csrf-token'
    ])
    disable_xss: bool = False
    disable_sqli: bool = False
    disable_csrf: bool = False

    # Reporting
    output_report: str = "report.html"
    report_format: str = "html"  # html, json, xml

    # Misc
    verbose: bool = False
    config_file: Optional[str] = None

    @classmethod
    def from_cli(cls):
        """Parse command line arguments and create Config"""
        parser = argparse.ArgumentParser(
            description="XSS, SQLi, CSRF Vulnerability Scanner",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  python main.py -u https://example.com
  python main.py -u https://example.com -d 5 --no-headless -o report.json
  python main.py --config scan_config.yaml
            """
        )

        # Target
        parser.add_argument("-u", "--url", help="Target URL to scan")
        parser.add_argument("-c", "--config", dest="config_file", help="Configuration file (YAML/JSON)")

        # Crawling
        parser.add_argument("-d", "--depth", type=int, default=None, help="Maximum crawl depth (default: 3)")
        parser.add_argument("--max-pages", type=int, default=None, help="Maximum pages to crawl (default: 100)")
        parser.add_argument("--no-same-domain", action="store_true", default=None, help="Allow crawling external domains")
        parser.add_argument("--crawl-delay", type=float, default=None, help="Delay between requests in seconds")

        # Browser
        parser.add_argument("--no-headless", action="store_true", default=None, help="Show browser window (disable headless)")
        parser.add_argument("--user-agent", help="Custom User-Agent string")
        parser.add_argument("--proxy", help="Proxy URL (e.g., http://127.0.0.1:8080)")
        parser.add_argument("--timeout", type=int, default=None, help="Page load timeout in ms")
        parser.add_argument("--max-contexts", type=int, default=None, help="Maximum concurrent browser contexts")

        # Testing
        parser.add_argument("--sql-timeout", type=int, default=None,
                            help="Timeout for time-based SQLi detection (seconds)")
        parser.add_argument("--no-xss", action="store_true", default=None, help="Disable XSS testing")
        parser.add_argument("--no-sqli", action="store_true", default=None, help="Disable SQLi testing")
        parser.add_argument("--no-csrf", action="store_true", default=None, help="Disable CSRF testing")

        # Reporting
        parser.add_argument("-o", "--output", default=None, help="Output report file")
        parser.add_argument("-f", "--format", choices=["html", "json", "xml"], default=None, help="Report format")

        # Payloads
        parser.add_argument("--xss-payloads", help="Custom XSS payloads file")
        parser.add_argument("--sqli-error-payloads", help="Custom SQLi error payloads file")
        parser.add_argument("--sqli-time-payloads", help="Custom SQLi time payloads file")

        # Misc
        parser.add_argument("-v", "--verbose", action="store_true", default=None, help="Verbose output")

        args = parser.parse_args()

        # If config file provided, load it first (URL can be overridden by CLI)
        config_dict = {}
        if args.config_file:
            config_dict = cls._load_config_file(args.config_file)

        # Override with CLI arguments
        if args.url:
            config_dict['target_url'] = args.url
        if args.depth is not None:
            config_dict['max_depth'] = args.depth
        if args.max_pages is not None:
            config_dict['max_pages'] = args.max_pages
        if args.no_same_domain:
            config_dict['same_domain_only'] = False
        if args.crawl_delay is not None:
            config_dict['crawl_delay'] = args.crawl_delay
        if args.no_headless:
            config_dict['headless'] = False
        if args.user_agent:
            config_dict['user_agent'] = args.user_agent
        if args.proxy:
            config_dict['proxy'] = args.proxy
        if args.timeout is not None:
            config_dict['timeout'] = args.timeout
        if args.max_contexts is not None:
            config_dict['max_contexts'] = args.max_contexts
        if args.sql_timeout is not None:
            config_dict['sql_timeout'] = args.sql_timeout
        if args.output is not None:
            config_dict['output_report'] = args.output
        if args.format is not None:
            config_dict['report_format'] = args.format
        if args.xss_payloads:
            config_dict['xss_payloads_file'] = args.xss_payloads
        if args.sqli_error_payloads:
            config_dict['sqli_error_payloads_file'] = args.sqli_error_payloads
        if args.sqli_time_payloads:
            config_dict['sqli_time_payloads_file'] = args.sqli_time_payloads
        if args.verbose:
            config_dict['verbose'] = True
        if args.config_file:
            config_dict['config_file'] = args.config_file

        # Store flags for disabling tests
        if args.no_xss is not None:
            config_dict['disable_xss'] = args.no_xss
        if args.no_sqli is not None:
            config_dict['disable_sqli'] = args.no_sqli
        if args.no_csrf is not None:
            config_dict['disable_csrf'] = args.no_csrf

        return cls(**config_dict)

    @staticmethod
    def _load_config_file(path: str) -> Dict[str, Any]:
        """Load configuration from YAML or JSON file"""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {path}")

        with open(path, 'r') as f:
            if path.suffix in ['.yaml', '.yml']:
                return yaml.safe_load(f)
            elif path.suffix == '.json':
                return json.load(f)
            else:
                raise ValueError(f"Unsupported config file format: {path.suffix}")

    def get_xss_payloads(self) -> List[str]:
        """Load XSS payloads from file, return defaults if file missing"""
        return self._load_payloads(self.xss_payloads_file, [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "\"><svg/onload=alert(1)>",
            "javascript:alert(1)",
            "'-alert(1)-'",
            "';alert(1);//",
            "<body onload=alert(1)>",
            "<input onfocus=alert(1) autofocus>",
            "<iframe src=javascript:alert(1)>",
            "<details open ontoggle=alert(1)>"
        ])

    def get_sqli_error_payloads(self) -> List[str]:
        """Load SQLi error-based payloads"""
        return self._load_payloads(self.sqli_error_payloads_file, [
            "'",
            "\"",
            "' OR '1'='1",
            "' OR '1'='1' --",
            "\" OR \"1\"=\"1",
            "' UNION SELECT NULL--",
            "' AND 1=1--",
            "' AND 1=2--",
            "'; DROP TABLE users--",
            "' OR SLEEP(5)--"
        ])

    def get_sqli_time_payloads(self) -> List[str]:
        """Load SQLi time-based payloads"""
        return self._load_payloads(self.sqli_time_payloads_file, [
            "' AND SLEEP(5)--",
            "' OR SLEEP(5)--",
            "\" AND SLEEP(5)--",
            "'; WAITFOR DELAY '00:00:05'--",
            "' AND (SELECT * FROM (SELECT(SLEEP(5)))a)--"
        ])

    def _load_payloads(self, filepath: str, defaults: List[str]) -> List[str]:
        """Helper to load payloads from file with fallback to defaults"""
        path = Path(filepath)
        if path.exists():
            with open(path, 'r', encoding='utf-8') as f:
                payloads = [line.strip() for line in f if line.strip() and not line.startswith('#')]
                if payloads:
                    return payloads
        return defaults


def load_config_from_file(path: str) -> Dict[str, Any]:
    """Backward-compatible module-level config loader."""
    return Config._load_config_file(path)
