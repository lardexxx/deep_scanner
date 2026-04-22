"""
XSS, SQLi, CSRF Vulnerability Scanner
A comprehensive web vulnerability scanner using Playwright and BeautifulSoup
"""

__version__ = "2.0.0"
__author__ = "Security Scanner"
__description__ = "Automated web vulnerability scanner for XSS, SQLi, and CSRF"

from scanner.config import Config
from scanner.browser_manager import BrowserManager
from scanner.crawler import Crawler
from scanner.xss_tester import XSSTester
from scanner.sqli_tester import SQLiTester
from scanner.csrf_tester import CSRFTester
from scanner.reporter import Reporter
from scanner.logger import setup_logger
from scanner.models import FormField, FormInfo, FormSubmitter
from scanner.request_builder import FormRequestBuilder, RequestTarget

__all__ = [
    'Config',
    'BrowserManager',
    'Crawler',
    'XSSTester',
    'SQLiTester',
    'CSRFTester',
    'Reporter',
    'setup_logger',
    'FormField',
    'FormInfo',
    'FormSubmitter',
    'FormRequestBuilder',
    'RequestTarget',
]
