#!/usr/bin/env python3
"""
XSS, SQLi, CSRF vulnerability scanner entrypoint.
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from scanner.browser_manager import BrowserManager
from scanner.config import Config
from scanner.crawler import Crawler
from scanner.csrf_tester import CSRFTester
from scanner.logger import setup_logger
from scanner.reporter import Reporter
from scanner.sqli_tester import SQLiTester
from scanner.utils import ensure_payloads_exist
from scanner.xss_tester import XSSTester


async def main():
    """Run the vulnerability scan."""
    config = Config.from_cli()
    if not config.target_url:
        raise SystemExit("Target URL is required. Use -u/--url.")

    logger = setup_logger(config.verbose)
    ensure_payloads_exist()

    browser_mgr = None
    sqli_tester = None
    csrf_tester = None

    xss_vulns = []
    sqli_vulns = []
    csrf_vulns = []

    try:
        browser_mgr = BrowserManager(config)
        await browser_mgr.start()

        crawler = Crawler(
            browser_mgr,
            config.target_url,
            config=config,
        )
        pages, forms = await crawler.crawl()
        logger.info(f"Crawled {len(pages)} pages, found {len(forms)} forms")

        if not config.disable_xss:
            xss_tester = XSSTester(browser_mgr, logger, config)
            await xss_tester.test_all(pages, forms)
            xss_vulns = xss_tester.vulnerabilities
        else:
            logger.info("XSS testing disabled by configuration")

        if not config.disable_sqli:
            sqli_tester = SQLiTester(logger, config)
            await sqli_tester.test_all(pages, forms)
            sqli_vulns = sqli_tester.vulnerabilities
        else:
            logger.info("SQLi testing disabled by configuration")

        if not config.disable_csrf:
            csrf_tester = CSRFTester(logger, config)
            await csrf_tester.test_all(forms, pages)
            csrf_vulns = csrf_tester.vulnerabilities
        else:
            logger.info("CSRF testing disabled by configuration")

        reporter = Reporter(config.output_report, config.report_format)
        report_path = reporter.generate(
            target_url=config.target_url,
            xss_vulns=xss_vulns,
            sqli_vulns=sqli_vulns,
            csrf_vulns=csrf_vulns,
            scan_stats={
                "pages_crawled": len(pages),
                "forms_tested": len(forms),
            },
        )

        print("\n" + "=" * 60)
        print("SCAN SUMMARY")
        print("=" * 60)
        print(f"XSS vulnerabilities found: {len(xss_vulns)}")
        print(f"SQLi vulnerabilities found: {len(sqli_vulns)}")
        print(f"CSRF vulnerabilities found: {len(csrf_vulns)}")
        print(f"Report saved to: {report_path}")
        print("=" * 60)
    finally:
        if browser_mgr:
            await browser_mgr.close()
        if sqli_tester:
            await sqli_tester.close()
        if csrf_tester:
            await csrf_tester.close()


def cli():
    """Synchronous wrapper for console entrypoints."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")


if __name__ == "__main__":
    cli()
