"""
CSRF Vulnerability Tester
Detects missing or weak anti-CSRF tokens, checks Referer/Origin validation,
and tests state-changing requests without proper protection
"""

import asyncio
import re
import hashlib
from urllib.parse import urlparse, urljoin
from typing import List, Dict, Any, Optional, Tuple, Set

import aiohttp
from bs4 import BeautifulSoup

from scanner.models import FormField, FormInfo
from scanner.request_builder import FormRequestBuilder, RequestTarget
from scanner.utils import looks_like_csrf_token
import logging


class CSRFTester:
    """CSRF vulnerability tester with multiple detection techniques"""

    # Common anti-CSRF token patterns
    TOKEN_PATTERNS = [
        r'csrf[a-zA-Z_]*token',
        r'csrf[a-zA-Z_]*',
        r'xsrf[a-zA-Z_]*token',
        r'xsrf[a-zA-Z_]*',
        r'_token',
        r'authenticity_token',
        r'csrfmiddlewaretoken',
        r'csrf-token',
        r'x-csrf-token',
        r'__RequestVerificationToken',
        r'anti[_-]?csrf',
        r'form_build_id'
    ]

    # Headers that may indicate CSRF protection
    CSRF_HEADERS = [
        'x-csrf-token',
        'x-xsrf-token',
        'x-csrf-protection',
        'csrf-token',
        'x-requested-with'
    ]

    def __init__(self, logger: logging.Logger, config):
        """
        Initialize CSRF tester

        Args:
            logger: Logger instance
            config: Configuration object
        """
        self.logger = logger
        self.config = config
        self.vulnerabilities: List[Dict[str, Any]] = []
        self.session: Optional[aiohttp.ClientSession] = None
        self.visited_forms: Set[str] = set()
        self.request_builder = FormRequestBuilder()

    async def _get_session(self) -> aiohttp.ClientSession:
        """Get or create HTTP session"""
        if not self.session:
            headers = {
                'User-Agent': self.config.user_agent if hasattr(self.config, 'user_agent') else 'Mozilla/5.0'
            }
            headers.update(getattr(self.config, "extra_headers", {}) or {})
            self.session = aiohttp.ClientSession(
                headers=headers
            )
        return self.session

    async def test_all(self, forms: List[FormInfo], pages: List[Dict[str, Any]]):
        """
        Run CSRF tests on all discovered forms

        Args:
            forms: List of form dictionaries from crawler
            pages: List of page dictionaries (for testing GET-based state changes)
        """
        if getattr(self.config, 'disable_csrf', False):
            self.logger.info("CSRF testing disabled by configuration")
            return

        self.logger.info(f"Starting CSRF testing on {len(forms)} forms")

        # Test each form
        for form in forms:
            await self._test_form_csrf(form)

        # Test for risky GET requests that modify state
        await self._test_risky_get_requests(pages)

        await self.close()
        self.logger.info(f"CSRF testing completed. Found {len(self.vulnerabilities)} vulnerabilities")

    async def _test_form_csrf(self, form_info: FormInfo):
        """
        Test a single form for CSRF vulnerabilities

        Steps:
        1. Check if form has CSRF token field
        2. If yes, attempt to submit without token
        3. Check if Referer/Origin headers are validated
        """
        action_url = form_info.action
        method = form_info.method.upper()

        # Skip GET forms for CSRF (though they can be vulnerable, less common)
        if method == 'GET':
            return

        # Check for CSRF token in form fields
        has_token = False
        token_name = None
        token_value = None

        for field in form_info.fields:
            if self._is_csrf_token_field(field.name):
                has_token = True
                token_name = field.name
                token_value = field.value
                break

        # Case 1: No CSRF token found at all
        if not has_token:
            if not getattr(self.config, "active_csrf", True):
                self.vulnerabilities.append({
                    'type': 'CSRF (Missing anti-CSRF token)',
                    'url': action_url,
                    'method': method,
                    'proof': 'No CSRF token field detected in form (passive finding)',
                    'confirmed': False,
                    'form_page': form_info.page_url
                })
                self.logger.warning(f"CSRF vulnerability (missing token): {action_url}")
                return

            # Verify by attempting a request without token (if we can determine impact)
            is_confirmed, proof = await self._attempt_csrf_exploit(form_info, remove_token=True)

            self.vulnerabilities.append({
                'type': 'CSRF (Missing anti-CSRF token)',
                'url': action_url,
                'method': method,
                'proof': proof or 'No CSRF token field detected in form',
                'confirmed': is_confirmed,
                'form_page': form_info.page_url
            })
            self.logger.warning(f"CSRF vulnerability (missing token): {action_url}")
            return

        # Case 2: Has token, but might be weak or not validated
        # Check if token is predictable (e.g., static, timestamp-based)
        token_strength = self._analyze_token_strength(token_name, token_value)

        if token_strength == 'weak':
            self.vulnerabilities.append({
                'type': 'CSRF (Weak/predictable token)',
                'url': action_url,
                'method': method,
                'proof': f'Token "{token_name}" appears weak: {token_strength}',
                'confirmed': False,
                'form_page': form_info.page_url
            })
            self.logger.warning(f"Weak CSRF token on {action_url}")

        if not getattr(self.config, "active_csrf", True):
            return

        # Attempt to bypass by removing token
        is_confirmed, proof = await self._attempt_csrf_exploit(form_info, remove_token=True)
        if is_confirmed:
            self.vulnerabilities.append({
                'type': 'CSRF (Token not validated - removal works)',
                'url': action_url,
                'method': method,
                'proof': proof,
                'confirmed': True,
                'form_page': form_info.page_url
            })
            return

        # Attempt to bypass using token from different session (requires more setup)
        # This would need a separate browser context, simplified here
        if await self._test_referer_validation(action_url, form_info):
            self.vulnerabilities.append({
                'type': 'CSRF (Missing Referer/Origin validation)',
                'url': action_url,
                'method': method,
                'proof': 'Request accepted with missing/forged Referer header',
                'confirmed': True,
                'form_page': form_info.page_url
            })

    def _is_csrf_token_field(self, field_name: str) -> bool:
        """Check if field name looks like CSRF token"""
        if not field_name:
            return False

        field_lower = field_name.lower()
        for pattern in self.TOKEN_PATTERNS:
            if re.search(pattern, field_lower):
                return True
        return False

    def _analyze_token_strength(self, token_name: str, token_value: str) -> str:
        """Analyze CSRF token strength"""
        if not token_value:
            return 'weak (empty)'

        # Check if token is static (same across requests) - would need multiple samples
        # Here just basic heuristics
        if len(token_value) < 16:
            return 'weak (too short)'

        # Check if token looks like timestamp
        if token_value.isdigit() and len(token_value) == 10:
            return 'weak (timestamp)'

        # Check if token is base64 or hex
        if re.match(r'^[A-Za-z0-9+/=]+$', token_value):
            return 'medium (likely random)'

        return 'unknown'

    async def _attempt_csrf_exploit(self, form_info: FormInfo, remove_token: bool = True) -> Tuple[bool, str]:
        """
        Attempt to submit form without CSRF token to verify vulnerability

        Returns:
            (is_vulnerable, proof_message)
        """
        token_name_removed = None
        exclude_names: Set[str] = set()
        for field in form_info.fields:
            if remove_token and self._is_csrf_token_field(field.name):
                token_name_removed = field.name
                exclude_names.add(field.name)

        target = self.request_builder.build(form_info, exclude_names=exclude_names)

        # Send request without token
        session = await self._get_session()

        try:
            # We need to detect if request succeeded in changing state
            # This is heuristic: check response status and content
            # For demo, we check if response is not an error (200 OK) and not redirect to login
            async with self._send_target(session, target, allow_redirects=False) as resp:
                status = resp.status
                text = await resp.text()

                # Indicators of successful processing
                if status == 200:
                    # Check for error messages that indicate token missing
                    error_indicators = ['csrf', 'token', 'invalid', 'missing', 'verification']
                    has_error = any(ind in text.lower() for ind in error_indicators)

                    if not has_error:
                        if remove_token and token_name_removed:
                            return True, f"Request accepted without CSRF token '{token_name_removed}' (HTTP {status})"
                        else:
                            return True, f"Request accepted with modified token (HTTP {status})"
                    else:
                        return False, f"Request rejected: error message detected"
                elif status in [302, 303, 307, 308]:
                    # Redirect might indicate success
                    location = resp.headers.get('Location', '')
                    if 'login' not in location.lower() and 'auth' not in location.lower():
                        return True, f"Redirect without token (to {location})"
                else:
                    return False, f"HTTP {status} - likely rejected"
        except Exception as e:
            self.logger.debug(f"CSRF exploit attempt failed: {e}")
            return False, str(e)

    async def _test_referer_validation(self, action_url: str, form_info: FormInfo) -> bool:
        """
        Test if server validates Referer/Origin headers
        """
        session = await self._get_session()
        target = self.request_builder.build(form_info)

        # Send request with missing Referer
        headers = {'Referer': '', 'Origin': ''}
        try:
            async with self._send_target(session, target, headers=headers, allow_redirects=False) as resp:
                if resp.status == 200:
                    # Check response for error about referer
                    text = await resp.text()
                    if 'referer' not in text.lower() and 'origin' not in text.lower():
                        return True
        except:
            pass

        # Send request with forged Referer
        headers = {'Referer': 'https://evil.com', 'Origin': 'https://evil.com'}
        try:
            async with self._send_target(session, target, headers=headers, allow_redirects=False) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    if 'referer' not in text.lower():
                        return True
        except:
            pass

        return False

    def _safe_field_value(self, field: FormField) -> str:
        return self.request_builder.safe_field_value(field)

    def _send_target(self, session: aiohttp.ClientSession, target: RequestTarget,
                     headers: Optional[Dict[str, str]] = None, allow_redirects: bool = False):
        method = target.method.lower()
        if method == "get":
            return session.get(
                target.url,
                headers=headers,
                ssl=False,
                allow_redirects=allow_redirects,
            )
        return session.request(
            method,
            target.url,
            data=target.data,
            headers=headers,
            ssl=False,
            allow_redirects=allow_redirects,
        )

    async def _test_risky_get_requests(self, pages: List[Dict[str, Any]]):
        """
        Detect GET requests that modify state (should be POST)
        """
        # Common action words that indicate state change
        risky_keywords = ['delete', 'remove', 'update', 'edit', 'change', 'create', 'add', 'upload', 'submit']

        for page in pages:
            url = page['url']
            url_lower = url.lower()

            # Check if URL contains risky keywords
            if any(keyword in url_lower for keyword in risky_keywords):
                # Heuristic: if it's a GET request that modifies data, it's a vulnerability
                self.vulnerabilities.append({
                    'type': 'CSRF (State-changing GET request)',
                    'url': url,
                    'method': 'GET',
                    'proof': f'URL contains action keyword ({url}) and uses GET method',
                    'confirmed': False,
                    'form_page': ''
                })
                self.logger.warning(f"Potentially risky GET request: {url}")

    async def close(self):
        """Close HTTP session"""
        if self.session:
            await self.session.close()
            self.session = None
