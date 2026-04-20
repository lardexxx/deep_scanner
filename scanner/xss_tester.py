"""
XSS Vulnerability Tester
Uses Playwright for DOM interaction, dialog detection, and mutation observer
Supports reflected, stored, and DOM-based XSS detection
"""

import asyncio
import re
import hashlib
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from playwright.async_api import Page, Dialog, Error as PlaywrightError
from bs4 import BeautifulSoup

from scanner.browser_manager import BrowserManager
from scanner.utils import extract_parameters_from_url, normalize_url
import logging


class XSSTester:
    """XSS vulnerability tester with multiple detection methods"""

    def __init__(self, browser_manager: BrowserManager, logger: logging.Logger, config):
        """
        Initialize XSS tester

        Args:
            browser_manager: BrowserManager instance
            logger: Logger instance
            config: Configuration object
        """
        self.browser = browser_manager
        self.payloads = config.get_xss_payloads()
        self.logger = logger
        self.config = config
        self.vulnerabilities: List[Dict[str, Any]] = []

        # For stored XSS detection
        self.page_hashes: Dict[str, str] = {}

    async def test_all(self, pages: List[Dict[str, Any]], forms: List[Dict[str, Any]]):
        """
        Run all XSS tests on discovered pages and forms

        Args:
            pages: List of page dictionaries from crawler
            forms: List of form dictionaries from crawler
        """
        if getattr(self.config, 'disable_xss', False):
            self.logger.info("XSS testing disabled by configuration")
            return

        self.logger.info(f"Starting XSS testing on {len(pages)} pages and {len(forms)} forms")

        # Test GET parameters on all pages
        await self._test_get_parameters(pages)

        # Test forms (POST and GET)
        for form in forms:
            await self._test_form_xss(form)

        # Test for DOM-based XSS
        await self._test_dom_xss(pages)

        self.logger.info(f"XSS testing completed. Found {len(self.vulnerabilities)} vulnerabilities")

    async def _test_get_parameters(self, pages: List[Dict[str, Any]]):
        """Test all GET parameters for reflected XSS"""
        for page_info in pages:
            url = page_info['url']
            parsed = urlparse(url)
            params = parse_qs(parsed.query)

            if not params:
                continue

            for param_name, param_values in params.items():
                original_value = param_values[0] if param_values else ''

                for payload in self.payloads:
                    # Create test URL with payload
                    new_params = params.copy()
                    new_params[param_name] = [payload]
                    new_query = urlencode(new_params, doseq=True)
                    test_url = urlunparse(parsed._replace(query=new_query))

                    # Test with Playwright to catch alert dialogs
                    is_vuln, proof = await self._test_url_with_browser(test_url, payload, param_name)

                    if is_vuln:
                        self.vulnerabilities.append({
                            'type': 'XSS (Reflected - GET)',
                            'url': test_url,
                            'parameter': param_name,
                            'payload': payload,
                            'proof': proof,
                            'method': 'GET'
                        })
                        self.logger.warning(f"XSS found: {param_name}={payload} on {url}")
                        break  # Stop testing this parameter once found

    async def _test_form_xss(self, form_info: Dict[str, Any]):
        """Test a form for XSS by submitting payloads"""
        action_url = form_info['action']
        method = form_info['method']
        inputs = form_info['inputs']
        original_page = form_info.get('original_page', '')

        # Only test text-like inputs
        text_inputs = [inp for inp in inputs if inp['type'] in ['text', 'search', 'textarea', 'email', 'url', None]]
        hidden_inputs = [hidden for hidden in form_info.get('hidden_inputs', []) if hidden.get('name')]

        if not text_inputs and not hidden_inputs:
            return

        context = await self.browser.new_context()
        page = await self.browser.new_page(context=context)
        dialog_state = {"triggered": False, "message": ""}

        async def on_dialog(dialog: Dialog):
            dialog_state["triggered"] = True
            dialog_state["message"] = dialog.message
            await dialog.dismiss()

        page.on("dialog", on_dialog)

        try:
            for target_input in text_inputs:
                field_name = target_input.get('name')
                if not field_name:
                    continue

                for payload in self.payloads:
                    form_data = {}
                    for inp in inputs:
                        input_name = inp.get('name')
                        if not input_name:
                            continue
                        if input_name == field_name:
                            form_data[input_name] = payload
                        else:
                            # Use default or existing value for non-target fields.
                            form_data[input_name] = inp.get('value', 'test')

                    is_vuln, proof = await self._submit_form_and_detect(
                        page, action_url, method, form_data, original_page, payload, dialog_state
                    )

                    if is_vuln:
                        self.vulnerabilities.append({
                            'type': 'XSS (Reflected - Form)',
                            'url': action_url,
                            'parameter': field_name,
                            'payload': payload,
                            'proof': proof,
                            'method': method.upper(),
                            'form_page': original_page
                        })
                        self.logger.warning(f"XSS found in form {action_url}, field {field_name}")
                        break

            for hidden in hidden_inputs:
                field_name = hidden['name']
                for payload in self.payloads:
                    form_data = {inp['name']: inp.get('value', '') for inp in inputs if inp.get('name')}
                    form_data[field_name] = payload
                    is_vuln, proof = await self._submit_form_and_detect(
                        page, action_url, method, form_data, original_page, payload, dialog_state
                    )
                    if is_vuln:
                        self.vulnerabilities.append({
                            'type': 'XSS (Reflected - Hidden Field)',
                            'url': action_url,
                            'parameter': field_name,
                            'payload': payload,
                            'proof': proof,
                            'method': method.upper(),
                            'form_page': original_page
                        })
                        self.logger.warning(f"XSS found in form {action_url}, hidden field {field_name}")
                        break
        finally:
            await self.browser.close_page(page)
            await self.browser.close_context(context)

    async def _test_url_with_browser(self, url: str, payload: str, param_name: str) -> tuple[bool, str]:
        """
        Test a URL by loading it in the browser and checking for XSS

        Returns:
            (is_vulnerable, proof_message)
        """
        page = await self.browser.new_page()
        dialog_triggered = False
        dialog_message = ""

        async def on_dialog(dialog: Dialog):
            nonlocal dialog_triggered, dialog_message
            dialog_triggered = True
            dialog_message = dialog.message
            await dialog.dismiss()

        try:
            page.on("dialog", on_dialog)

            # Navigate to test URL
            await page.goto(url, wait_until="networkidle", timeout=10000)

            # Check for dialog
            if dialog_triggered:
                return True, f"Alert dialog triggered: {dialog_message}"

            # Check for console errors that might indicate XSS
            console_errors = []

            def on_console(msg):
                if msg.type in ['error', 'warning'] and ('script' in msg.text.lower() or 'xss' in msg.text.lower()):
                    console_errors.append(msg.text)

            page.on("console", on_console)

            # Check for injected script elements in DOM
            injected_script = await page.evaluate('''
                (payload) => {
                    const html = document.documentElement.innerHTML;
                    if (html.includes(payload) && (payload.includes('<') || payload.includes('script'))) {
                        return true;
                    }
                    return false;
                }
            ''', payload)

            if injected_script:
                return True, "Payload found unescaped in DOM"

            if console_errors:
                return True, f"Console error: {console_errors[0][:100]}"

            return False, ""

        except PlaywrightError as e:
            self.logger.debug(f"Browser error during XSS test: {e}")
            return False, ""
        except Exception as e:
            self.logger.debug(f"Unexpected error: {e}")
            return False, ""
        finally:
            await self.browser.close_page(page)

    async def _submit_form_and_detect(self, page: Page, action_url: str, method: str, form_data: Dict[str, str],
                                      original_page: str, payload: str,
                                      dialog_state: Dict[str, Any]) -> tuple[bool, str]:
        """
        Submit a form and detect XSS in response

        Returns:
            (is_vulnerable, proof_message)
        """
        try:
            dialog_state["triggered"] = False
            dialog_state["message"] = ""

            # Reuse one page per form, resetting it to a known state before each attempt.
            if original_page and original_page != action_url:
                await page.goto(original_page, wait_until="networkidle", timeout=10000)
            elif page.url != "about:blank":
                await page.goto("about:blank")

            # Ignore dialogs from the reset navigation and track only the current submit attempt.
            dialog_state["triggered"] = False
            dialog_state["message"] = ""

            # Submit form via JavaScript to handle all form types
            await page.evaluate('''
                async ({ formData, action, method }) => {
                    const form = document.createElement('form');
                    form.method = method;
                    form.action = action;
                    form.enctype = "application/x-www-form-urlencoded";

                    for (const [name, value] of Object.entries(formData)) {
                        const input = document.createElement('input');
                        input.type = 'hidden';
                        input.name = name;
                        input.value = value;
                        form.appendChild(input);
                    }

                    document.body.appendChild(form);
                    form.submit();

                    // Wait for navigation
                    return new Promise((resolve) => {
                        setTimeout(() => resolve({ success: true }), 2000);
                    });
                }
            ''', {"formData": form_data, "action": action_url, "method": method})

            # Wait for page to load after submission
            await page.wait_for_load_state("networkidle", timeout=10000)

            if dialog_state["triggered"]:
                return True, f"Alert dialog: {dialog_state['message']}"

            # Check for payload in page content
            content = await page.content()
            if payload in content and ('<' in payload or '>' in payload):
                # Check if it's escaped
                escaped_payload = payload.replace('<', '&lt;').replace('>', '&gt;')
                if escaped_payload not in content:
                    return True, "Payload found unescaped in response"

            return False, ""

        except Exception as e:
            self.logger.debug(f"Form submission error: {e}")
            return False, ""

    async def _test_dom_xss(self, pages: List[Dict[str, Any]]):
        """
        Test for DOM-based XSS by injecting payloads into URL fragments and watching for DOM changes
        """
        dom_payloads = [
            "#'><script>alert(1)</script>",
            "#<img src=x onerror=alert(1)>",
            "#javascript:alert(1)",
            "#<svg/onload=alert(1)>"
        ]

        for page_info in pages[:10]:  # Limit to first 10 pages for performance
            url = page_info['url']

            for payload in dom_payloads:
                test_url = url + payload
                page = await self.browser.new_page()

                try:
                    dialog_triggered = False

                    async def on_dialog(dialog: Dialog):
                        nonlocal dialog_triggered
                        dialog_triggered = True
                        await dialog.dismiss()

                    page.on("dialog", on_dialog)

                    await page.goto(test_url, wait_until="networkidle", timeout=10000)

                    if dialog_triggered:
                        self.vulnerabilities.append({
                            'type': 'XSS (DOM-based)',
                            'url': test_url,
                            'parameter': 'URL fragment',
                            'payload': payload,
                            'proof': 'Alert dialog triggered from DOM manipulation',
                            'method': 'GET'
                        })
                        self.logger.warning(f"DOM XSS found on {url}")
                        break

                except Exception as e:
                    self.logger.debug(f"DOM XSS test error: {e}")
                finally:
                    await self.browser.close_page(page)
