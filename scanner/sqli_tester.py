"""
SQL Injection Vulnerability Tester
Supports error-based, time-based, and boolean-based blind SQL injection
Uses aiohttp for efficient concurrent requests and timing attacks
"""

import asyncio
import aiohttp
import time
import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import List, Dict, Any, Optional, Tuple

from bs4 import BeautifulSoup

import logging


class SQLiTester:
    """SQL Injection tester with multiple detection techniques"""

    # Common SQL error patterns
    SQL_ERROR_PATTERNS = [
        r"SQL syntax.*MySQL",
        r"Warning.*mysql_.*",
        r"MySQLSyntaxErrorException",
        r"valid MySQL result",
        r"PostgreSQL.*ERROR",
        r"Warning.*\Wpg_.*",
        r"valid PostgreSQL result",
        r"ORA-[0-9]{5}",
        r"Oracle error",
        r"Oracle Driver",
        r"SQLite/JDBCDriver",
        r"SQLite.Exception",
        r"System.Data.SQLite.SQLiteException",
        r"Warning.*sqlite_.*",
        r"valid SQLite",
        r"SQL Server.*Driver",
        r"Driver.*SQL Server",
        r"SQLServer JDBC Driver",
        r"com.microsoft.sqlserver",
        r"Unclosed quotation mark",
        r"Microsoft OLE DB Provider for ODBC Drivers",
        r"Microsoft OLE DB Provider for SQL Server",
        r"Incorrect syntax near",
        r"Syntax error.*in query expression",
        r"Stack trace:",
        r"SQLSTATE",
        r"mysql_fetch",
        r"mysqli_error",
        r"PDOException",
        r"\[SQL",
        r"\] in /",
        r"Division by zero in"
    ]

    # Boolean comparison patterns for blind detection
    BOOLEAN_TRUE_INDICATORS = [
        "welcome", "success", "true", "yes", "found", "match", "valid"
    ]

    def __init__(self, logger: logging.Logger, config):
        """
        Initialize SQLi tester

        Args:
            logger: Logger instance
            config: Configuration object
        """
        self.error_payloads = config.get_sqli_error_payloads()
        self.time_payloads = config.get_sqli_time_payloads()
        self.timeout = config.sql_timeout
        self.concurrent = config.sql_concurrent
        self.logger = logger or logging.getLogger(__name__)
        self.config = config
        self.vulnerabilities: List[Dict[str, Any]] = []
        self.session: Optional[aiohttp.ClientSession] = None
        self.semaphore: Optional[asyncio.Semaphore] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        """Get or create aiohttp session"""
        if not self.session:
            self.session = aiohttp.ClientSession(
                headers={
                    'User-Agent': self.config.user_agent
                },
                timeout=aiohttp.ClientTimeout(total=self.timeout + 5)
            )
        return self.session

    async def test_all(self, pages: List[Dict[str, Any]], forms: List[Dict[str, Any]]):
        """
        Run SQLi tests on all discovered parameters

        Args:
            pages: List of page dictionaries from crawler
            forms: List of form dictionaries from crawler
        """
        if getattr(self, 'config', None) and getattr(self.config, 'disable_sqli', False):
            self.logger.info("SQLi testing disabled by configuration")
            return

        self.logger.info(f"Starting SQLi testing on {len(pages)} pages")
        self.semaphore = asyncio.Semaphore(self.concurrent)

        # Collect all test targets (URLs with GET parameters)
        get_targets = []
        for page in pages:
            url = page['url']
            params = self._extract_get_params(url)
            if params:
                get_targets.append((url, params))

        self.logger.info(f"Testing {len(get_targets)} URLs with GET parameters")

        # Test GET parameters
        tasks = [self._test_get_parameters(url, params) for url, params in get_targets]
        await asyncio.gather(*tasks)

        # Test POST parameters from forms (only if they have text inputs)
        post_targets = []
        for form in forms:
            if form['method'].lower() == 'post':
                # Collect all text-like input names
                text_inputs = [inp['name'] for inp in form['inputs']
                               if inp['type'] in ['text', 'search', 'textarea', None]]
                if text_inputs:
                    post_targets.append((form['action'], text_inputs, form))

        self.logger.info(f"Testing {len(post_targets)} POST endpoints")
        for action, param_names, form in post_targets:
            await self._test_post_parameters(action, param_names, form)

        await self.close()
        self.logger.info(f"SQLi testing completed. Found {len(self.vulnerabilities)} vulnerabilities")

    def _extract_get_params(self, url: str) -> Dict[str, str]:
        """Extract GET parameters from URL"""
        parsed = urlparse(url)
        if parsed.query:
            return {k: v[0] for k, v in parse_qs(parsed.query).items()}
        return {}

    async def _test_get_parameters(self, url: str, params: Dict[str, str]):
        """Test GET parameters for SQL injection"""
        parsed = urlparse(url)

        for param_name, original_value in params.items():
            # Error-based tests
            for payload in self.error_payloads:
                test_value = original_value + payload
                new_params = params.copy()
                new_params[param_name] = test_value
                test_url = self._build_url(parsed, new_params)

                is_vuln, proof = await self._test_error_based(test_url, param_name, payload)
                if is_vuln:
                    self.vulnerabilities.append({
                        'type': 'SQLi (Error-based)',
                        'url': test_url,
                        'parameter': param_name,
                        'payload': payload,
                        'proof': proof,
                        'method': 'GET'
                    })
                    self.logger.warning(f"Error-based SQLi found: {param_name} on {url}")
                    break

            # If error-based found, skip time-based for this parameter
            if any(v['parameter'] == param_name and 'Error-based' in v['type'] for v in self.vulnerabilities):
                continue

            # Time-based tests
            for payload in self.time_payloads:
                test_value = original_value + payload
                new_params = params.copy()
                new_params[param_name] = test_value
                test_url = self._build_url(parsed, new_params)

                is_vuln, delay = await self._test_time_based(url, test_url)
                if is_vuln:
                    self.vulnerabilities.append({
                        'type': 'SQLi (Time-based)',
                        'url': test_url,
                        'parameter': param_name,
                        'payload': payload,
                        'proof': f'Response delay of {delay:.2f} seconds',
                        'method': 'GET'
                    })
                    self.logger.warning(f"Time-based SQLi found: {param_name} on {url}")
                    break

            # Boolean-based blind tests (optional)
            if not any(v['parameter'] == param_name for v in self.vulnerabilities):
                is_vuln, proof = await self._test_boolean_based(url, param_name, original_value)
                if is_vuln:
                    self.vulnerabilities.append({
                        'type': 'SQLi (Boolean-based blind)',
                        'url': url,
                        'parameter': param_name,
                        'payload': "' AND '1'='1",
                        'proof': proof,
                        'method': 'GET'
                    })

    def _build_url(self, parsed, params: Dict[str, str]) -> str:
        """Build URL with new parameters"""
        new_query = urlencode(params, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    async def _test_error_based(self, url: str, param: str, payload: str) -> Tuple[bool, str]:
        """Test for error-based SQL injection"""
        async with self.semaphore:
            try:
                session = await self._get_session()
                start_time = time.time()
                async with session.get(url, ssl=False) as response:
                    text = await response.text()
                    elapsed = time.time() - start_time

                    # Check for SQL errors in response
                    for pattern in self.SQL_ERROR_PATTERNS:
                        if re.search(pattern, text, re.IGNORECASE):
                            # Extract snippet around error
                            error_snippet = self._extract_error_snippet(text, pattern)
                            return True, f"SQL error detected: {error_snippet[:200]}"

                    return False, ""
            except Exception as e:
                self.logger.debug(f"Error-based test failed for {url}: {e}")
                return False, ""

    async def _test_time_based(self, baseline_url: str, test_url: str) -> Tuple[bool, float]:
        """Test for time-based SQL injection using sleep commands"""
        async with self.semaphore:
            try:
                session = await self._get_session()

                # Measure baseline response time
                baseline_start = time.time()
                async with session.get(baseline_url, ssl=False) as response:
                    await response.text()
                baseline_time = time.time() - baseline_start

                # Test with time-based payload
                test_start = time.time()
                async with session.get(test_url, ssl=False, timeout=self.timeout + 2) as response:
                    await response.text()
                test_time = time.time() - test_start

                # If significantly slower (more than 1 second difference and at least 0.5s extra)
                if test_time > baseline_time + 1.0 and test_time >= self.timeout * 0.8:
                    return True, test_time

                return False, 0
            except asyncio.TimeoutError:
                # Timeout indicates possible time-based injection
                return True, float(self.timeout + 1)
            except Exception as e:
                self.logger.debug(f"Time-based test failed for {test_url}: {e}")
                return False, 0

    async def _test_boolean_based(self, url: str, param: str, original_value: str) -> Tuple[bool, str]:
        """Test for boolean-based blind SQL injection by comparing responses"""
        try:
            session = await self._get_session()

            # Get baseline response (true condition)
            true_payload = original_value + "' AND '1'='1"
            false_payload = original_value + "' AND '1'='2"

            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            params_true = {k: v[0] if k != param else true_payload for k, v in params.items()}
            params_false = {k: v[0] if k != param else false_payload for k, v in params.items()}

            url_true = self._build_url(parsed, params_true)
            url_false = self._build_url(parsed, params_false)

            # Get both responses
            async with session.get(url_true, ssl=False) as resp_true:
                text_true = await resp_true.text()
            async with session.get(url_false, ssl=False) as resp_false:
                text_false = await resp_false.text()

            # Check for significant difference in content
            soup_true = BeautifulSoup(text_true, 'lxml')
            soup_false = BeautifulSoup(text_false, 'lxml')

            # Compare lengths or presence of keywords
            len_true = len(text_true)
            len_false = len(text_false)
            diff_ratio = abs(len_true - len_false) / max(len_true, len_false) if max(len_true, len_false) > 0 else 0

            if diff_ratio > 0.2:  # 20% difference indicates possible boolean injection
                return True, f"Response length difference: {len_true} vs {len_false} chars"

            return False, ""
        except Exception as e:
            self.logger.debug(f"Boolean-based test failed: {e}")
            return False, ""

    async def _test_post_parameters(self, action_url: str, param_names: List[str], form_info: Dict[str, Any]):
        """Test POST parameters for SQL injection"""
        for param_name in param_names:
            for payload in self.error_payloads[:5]:  # Limit payloads for performance
                data = self._build_form_data(form_info, param_name, payload)

                is_vuln, proof = await self._test_post_error_based(action_url, data, param_name, payload)
                if is_vuln:
                    self.vulnerabilities.append({
                        'type': 'SQLi (Error-based - POST)',
                        'url': action_url,
                        'parameter': param_name,
                        'payload': payload,
                        'proof': proof,
                        'method': 'POST'
                    })
                    self.logger.warning(f"POST SQLi found: {param_name} on {action_url}")
                    break

    def _build_form_data(self, form_info: Dict[str, Any], inject_param: str, payload: str) -> Dict[str, str]:
        """Build form data with payload injected into specified parameter"""
        data = {}
        for inp in form_info['inputs']:
            if inp['name'] == inject_param:
                data[inp['name']] = payload
            else:
                data[inp['name']] = inp.get('value', 'test')
        # Add hidden inputs
        for hidden in form_info.get('hidden_inputs', []):
            if hidden['name'] not in data:
                data[hidden['name']] = hidden.get('value', '')
        return data

    async def _test_post_error_based(self, url: str, data: Dict[str, str], param: str, payload: str) -> Tuple[
        bool, str]:
        """Test POST request for error-based SQL injection"""
        async with self.semaphore:
            try:
                session = await self._get_session()
                async with session.post(url, data=data, ssl=False) as response:
                    text = await response.text()

                    for pattern in self.SQL_ERROR_PATTERNS:
                        if re.search(pattern, text, re.IGNORECASE):
                            error_snippet = self._extract_error_snippet(text, pattern)
                            return True, f"SQL error: {error_snippet[:200]}"
                    return False, ""
            except Exception as e:
                self.logger.debug(f"POST test failed: {e}")
                return False, ""

    def _extract_error_snippet(self, text: str, pattern: str) -> str:
        """Extract surrounding text around error pattern"""
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            start = max(0, match.start() - 50)
            end = min(len(text), match.end() + 150)
            snippet = text[start:end].replace('\n', ' ')
            return snippet
        return "Error pattern matched"

    async def close(self):
        """Close aiohttp session"""
        if self.session:
            await self.session.close()
            self.session = None
