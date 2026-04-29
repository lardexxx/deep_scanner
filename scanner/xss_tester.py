"""
XSS vulnerability tester.

The tester keeps one public XSSTester facade, but separates reflected, stored,
and DOM-based checks internally because each class of XSS has different data
sources and confirmation rules.
"""

import json
from time import perf_counter
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse, quote

import aiohttp
from playwright.async_api import (
    Dialog,
    Error as PlaywrightError,
    Frame,
    Page,
    TimeoutError as PlaywrightTimeoutError,
)

from scanner.browser_manager import BrowserManager
from scanner.models import FormField, FormInfo, FormSubmitter
import logging


DOM_SINK_INSTRUMENTATION = r"""
() => {
    if (window.__xssInstrumentationInstalled) return;
    window.__xssInstrumentationInstalled = true;
    window.__xssHits = [];
    window.__xssSinkHits = [];
    window.__xssExpectedPayload = "";

    const recordSink = (sink, value) => {
        const payload = window.__xssExpectedPayload || "";
        const text = String(value ?? "");
        if (payload && text.includes(payload)) {
            window.__xssSinkHits.push({ sink, value: text.slice(0, 500) });
        }
    };

    const patchSetter = (proto, property, sinkName) => {
        const descriptor = Object.getOwnPropertyDescriptor(proto, property);
        if (!descriptor || !descriptor.set || !descriptor.get) return;
        Object.defineProperty(proto, property, {
            configurable: true,
            enumerable: descriptor.enumerable,
            get: descriptor.get,
            set(value) {
                recordSink(sinkName, value);
                return descriptor.set.call(this, value);
            }
        });
    };

    patchSetter(Element.prototype, "innerHTML", "Element.innerHTML");
    patchSetter(Element.prototype, "outerHTML", "Element.outerHTML");

    const originalInsertAdjacentHTML = Element.prototype.insertAdjacentHTML;
    Element.prototype.insertAdjacentHTML = function(position, html) {
        recordSink("Element.insertAdjacentHTML", html);
        return originalInsertAdjacentHTML.call(this, position, html);
    };

    const originalWrite = Document.prototype.write;
    Document.prototype.write = function(...args) {
        recordSink("document.write", args.join(""));
        return originalWrite.apply(this, args);
    };

    const originalWriteln = Document.prototype.writeln;
    Document.prototype.writeln = function(...args) {
        recordSink("document.writeln", args.join(""));
        return originalWriteln.apply(this, args);
    };

    const originalEval = window.eval;
    window.eval = function(code) {
        recordSink("eval", code);
        return originalEval.call(this, code);
    };

    const OriginalFunction = window.Function;
    window.Function = function(...args) {
        recordSink("Function", args.join("\n"));
        return OriginalFunction.apply(this, args);
    };

    const originalSetTimeout = window.setTimeout;
    window.setTimeout = function(handler, timeout, ...args) {
        if (typeof handler === "string") recordSink("setTimeout(string)", handler);
        return originalSetTimeout.call(this, handler, timeout, ...args);
    };

    const originalSetInterval = window.setInterval;
    window.setInterval = function(handler, timeout, ...args) {
        if (typeof handler === "string") recordSink("setInterval(string)", handler);
        return originalSetInterval.call(this, handler, timeout, ...args);
    };
}
"""


class XSSTester:
    """Runs reflected, stored, and DOM XSS checks."""

    def __init__(self, browser_manager: BrowserManager, logger: logging.Logger, config):
        self.browser = browser_manager
        self.payloads = config.get_xss_payloads()
        self.logger = logger
        self.config = config
        self.vulnerabilities: List[Dict[str, Any]] = []
        self._seen_vulnerabilities = set()
        self.session: Optional[aiohttp.ClientSession] = None
        self.payload_limit = config.xss_max_payloads_per_field #default 4
        self.active_payloads = self.payloads[:self.payload_limit]


    async def test_all(self, pages: List[Dict[str, Any]], forms: List[FormInfo]):
        try:
            if self.config.disable_xss:
                self.logger.info("XSS testing disabled by configuration")
                return

            stored_state = "on" if self.config.active_stored_xss else "off"

            self.logger.info(f"Starting XSS testing on {len(pages)} pages and {len(forms)} forms")
            self.logger.info(f"XSS payloads per field: {len(self.active_payloads)} (stored={stored_state})")

            xss_timings: Dict[str, float] = {}

            stage_start = perf_counter()
            await self._test_reflected_get_parameters(pages)
            xss_timings["reflected_get"] = perf_counter() - stage_start
            self.logger.info(f"XSS reflected GET stage completed in {xss_timings['reflected_get']:.2f}s")

            stage_start = perf_counter()
            await self._test_dom_xss(pages)
            xss_timings["dom"] = perf_counter() - stage_start
            self.logger.info(f"XSS DOM stage completed in {xss_timings['dom']:.2f}s")

            if getattr(self.config, "active_forms", True):
                stage_start = perf_counter()
                await self._test_reflected_forms(forms)
                xss_timings["reflected_forms"] = perf_counter() - stage_start
                self.logger.info(f"XSS reflected form stage completed in {xss_timings['reflected_forms']:.2f}s")
            else:
                self.logger.info("Skipping active reflected form XSS tests")

            if getattr(self.config, "active_stored_xss", True) and getattr(self.config, "active_forms", True):
                stage_start = perf_counter()
                await self._test_stored_forms(forms, pages)
                xss_timings["stored"] = perf_counter() - stage_start
                self.logger.info(f"XSS stored stage completed in {xss_timings['stored']:.2f}s")
            else:
                self.logger.info("Skipping stored XSS form submissions")

            self.logger.info(f"XSS testing completed. Found {len(self.vulnerabilities)} vulnerabilities")
        finally:
            await self.close()

    async def _test_reflected_get_parameters(self, pages: List[Dict[str, Any]]):
        """Test URL query parameters for immediate reflected XSS."""
        tested_params = set()
        for page_info in pages:
            url = page_info["url"]
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if not params:
                continue

            context, page, dialog_state = await self._create_isolated_page() #распаковка картежа параметров страницы
            try:
                for param_name in params:
                    target_key = (parsed.scheme, parsed.netloc, parsed.path, param_name)
                    if target_key in tested_params:
                        continue
                    tested_params.add(target_key)

                    for payload in self.active_payloads:
                        new_params = params.copy()
                        new_params[param_name] = [payload]
                        test_url = urlunparse(parsed._replace(query=urlencode(new_params, doseq=True)))

                        is_vuln, proof = await self._test_url_execution(
                            test_url,
                            payload,
                            source=f"query parameter {param_name}",
                            page=page,
                            dialog_state=dialog_state,
                        )
                        if is_vuln:
                            self._add_vulnerability(
                                "XSS (Reflected - GET)",
                                test_url,
                                param_name,
                                payload,
                                proof,
                                "GET",
                            )
                            break
            finally:
                await self.browser.close_page(page)
                await self.browser.close_context(context)

    async def _test_reflected_forms(self, forms: List[FormInfo]):
        """Test browser forms by filling and submitting the real DOM form."""
        for form in forms:
            targets = form.xss_primary_fields
            if not targets:
                continue

            context, page, dialog_state = await self._create_isolated_page()
            try:
                for field in targets:
                    for payload in self.active_payloads:
                        is_vuln, proof = await self._submit_real_form_and_detect(
                            form=form,
                            target_field=field,
                            payload=payload,
                            xss_kind="reflected",
                            page=page,
                            dialog_state=dialog_state,
                        )
                        if is_vuln:
                            self._add_vulnerability(
                                "XSS (Reflected - Form)",
                                form.action,
                                field.name,
                                payload,
                                proof,
                                form.method.upper(),
                                form_page=form.page_url,
                                form_fingerprint=form.fingerprint,
                            )
                            break
            finally:
                await self.browser.close_page(page)
                await self.browser.close_context(context)

    async def _test_stored_forms(self, forms: List[FormInfo], pages: List[Dict[str, Any]]):
        """Submit unique canary payloads and revisit pages to detect persistence."""
        revisit_urls = self._stored_revisit_urls(forms, pages)
        max_forms = getattr(self.config, "stored_xss_max_forms", 2)
        max_fields = getattr(self.config, "stored_xss_max_fields", 1)
        tested_forms = 0

        for form in forms:
            if form.method.lower() != "post":
                continue
            if max_forms and tested_forms >= max_forms:
                break
            tested_forms += 1

            context, page, dialog_state = await self._create_isolated_page()
            try:
                for field in form.xss_primary_fields[:max_fields]:
                    canary = f"xss_stored_{uuid.uuid4().hex[:10]}"
                    payload = self._stored_payload(canary)

                    submitted, proof = await self._submit_real_form_and_detect(
                        form=form,
                        target_field=field,
                        payload=payload,
                        xss_kind="stored",
                        canary=canary,
                        page=page,
                        dialog_state=dialog_state,
                    )
                    if submitted:
                        self._add_vulnerability(
                            "XSS (Stored - Immediate Execution)",
                            form.action,
                            field.name,
                            payload,
                            proof,
                            form.method.upper(),
                            form_page=form.page_url,
                            form_fingerprint=form.fingerprint,
                        )
                        continue

                    stored_hit, stored_proof, hit_url = await self._revisit_for_stored_xss(
                        revisit_urls,
                        canary,
                        payload,
                    )
                    if stored_hit:
                        self._add_vulnerability(
                            "XSS (Stored)",
                            hit_url,
                            field.name,
                            payload,
                            stored_proof,
                            "GET",
                            form_page=form.page_url,
                            form_fingerprint=form.fingerprint,
                        )
            finally:
                await self.browser.close_page(page)
                await self.browser.close_context(context)

    async def _test_dom_xss(self, pages: List[Dict[str, Any]]):
        """Test DOM XSS sources: query, hash, path, window.name, storage, and postMessage."""
        dom_payloads = [
            "<img src=x onerror=alert(1)>",
            "\"><svg/onload=alert(1)>",
            "'><script>alert(1)</script>",
        ]

        max_pages = getattr(self.config, "dom_max_pages", 10)
        max_payloads = getattr(self.config, "dom_max_payloads", len(dom_payloads))
        stop_after_first = getattr(self.config, "dom_stop_after_first", False)

        for page_info in pages[:max_pages]:
            url = page_info["url"]
            for payload in dom_payloads[:max_payloads]:
                tests = [
                    ("location.search", self._url_with_dom_query(url, payload), {"baseline_url": url}),
                    ("location.hash", self._url_with_dom_hash(url, payload), None),
                    ("location.pathname", self._url_with_dom_path(url, payload), {"baseline_url": url}),
                ]

                for source, test_url, setup in tests:
                    classification, proof = await self._test_dom_source(test_url, payload, source, setup)
                    if classification == "dom":
                        self._add_vulnerability(
                            "XSS (DOM-based)",
                            test_url,
                            source,
                            payload,
                            proof,
                            "GET",
                        )
                        if stop_after_first:
                            return
                        break
                    if classification == "reflected":
                        vuln_type, parameter = self._dom_reflection_metadata(source)
                        self._add_vulnerability(
                            vuln_type,
                            test_url,
                            parameter,
                            payload,
                            proof,
                            "GET",
                        )
                        break

                classification, proof = await self._test_dom_source(
                    url,
                    payload,
                    "window.name",
                    {"window_name": payload},
                )
                if classification == "dom":
                    self._add_vulnerability("XSS (DOM-based)", url, "window.name", payload, proof, "GET")
                    if stop_after_first:
                        return
                    continue

                classification, proof = await self._test_dom_source(
                    url,
                    payload,
                    "localStorage/sessionStorage",
                    {"storage": payload},
                )
                if classification == "dom":
                    self._add_vulnerability(
                        "XSS (DOM-based)",
                        url,
                        "localStorage/sessionStorage",
                        payload,
                        proof,
                        "GET",
                    )
                    if stop_after_first:
                        return
                    continue

                classification, proof = await self._test_dom_source(
                    url,
                    payload,
                    "postMessage",
                    {"post_message": payload},
                )
                if classification == "dom":
                    self._add_vulnerability("XSS (DOM-based)", url, "postMessage", payload, proof, "GET")
                    if stop_after_first:
                        return

    async def _submit_real_form_and_detect(
        self,
        form: FormInfo,
        target_field: FormField,
        payload: str,
        xss_kind: str,
        canary: Optional[str] = None,
        page: Optional[Page] = None,
        dialog_state: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str]:
        owns_context = page is None
        context = None
        if page is None or dialog_state is None:
            context, page, dialog_state = await self._create_isolated_page()

        try:
            self._reset_dialog_state(dialog_state)
            await self._prime_payload(page, payload)
            await page.goto(form.page_url, wait_until="domcontentloaded", timeout=15000)
            await self._wait_for_page_settle(page)

            frame = self._find_frame(page, form.frame_url)
            if not frame:
                return False, f"Form frame not found: {form.frame_url}"

            form_locator = frame.locator(form.selector).first
            await form_locator.wait_for(state="attached", timeout=5000)

            await self._prepare_form_fields(frame, form, target_field, payload)
            self._reset_dialog_state(dialog_state)
            await self._submit_form(frame, form)
            await self._wait_for_page_settle(page)

            _, proof = await self._detect_xss(page, payload, dialog_state, canary=canary)
            if proof:
                return True, f"{xss_kind.capitalize()} form execution detected: {proof}"

            return False, ""

        except PlaywrightTimeoutError as e:
            self.logger.debug(f"Form XSS timeout on {form.page_url}: {e}")
            return False, ""
        except PlaywrightError as e:
            self.logger.debug(f"Form XSS browser error on {form.page_url}: {e}")
            return False, ""
        except Exception as e:
            self.logger.debug(f"Form XSS error on {form.page_url}: {e}")
            return False, ""
        finally:
            if owns_context and page is not None:
                await self.browser.close_page(page)
            if owns_context and context is not None:
                await self.browser.close_context(context)

    async def _prepare_form_fields(self, frame: Frame, form: FormInfo,
                                   target_field: FormField, payload: str):
        for field in form.fields:
            if field.disabled:
                continue

            value = payload if field.name == target_field.name else self._safe_field_value(field)
            if field.name == target_field.name:
                await self._set_field_value(frame, field, value, force=True)
            elif field.xss_mode in {"primary", "secondary"} or field.required:
                await self._set_field_value(frame, field, value, force=False)

    async def _set_field_value(self, frame: Frame, field: FormField, value: str, force: bool):
        locator = frame.locator(field.selector).first
        try:
            await locator.wait_for(state="attached", timeout=3000)

            if field.tag == "select":
                selected = field.selected_options or field.options
                if selected:
                    await locator.select_option(value=selected[0], timeout=3000)
                return

            if field.type in {"checkbox", "radio"}:
                if field.checked:
                    await locator.check(timeout=3000)
                return

            if field.readonly and not force:
                return

            await locator.fill(value, timeout=3000)

        except Exception:
            if force:
                await frame.evaluate(
                    """
                    ({ selector, value }) => {
                        const element = document.querySelector(selector);
                        if (!element) return;
                        element.removeAttribute("readonly");
                        element.value = value;
                        element.dispatchEvent(new Event("input", { bubbles: true }));
                        element.dispatchEvent(new Event("change", { bubbles: true }));
                    }
                    """,
                    {"selector": field.selector, "value": value},
                )

    async def _submit_form(self, frame: Frame, form: FormInfo):
        submitter = self._choose_submitter(form)
        if submitter and submitter.selector:
            try:
                await frame.locator(submitter.selector).first.click(timeout=5000)
                return
            except Exception as e:
                self.logger.debug(f"Submitter click failed for {form.action}: {e}")

        await frame.evaluate(
            """
            (selector) => {
                const form = document.querySelector(selector);
                if (!form) return;
                if (form.requestSubmit) {
                    form.requestSubmit();
                } else {
                    form.submit();
                }
            }
            """,
            form.selector,
        )

    async def _test_url_execution(self, url: str, payload: str, source: str,
                                  page: Optional[Page] = None,
                                  dialog_state: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        owns_context = page is None
        context = None
        if page is None or dialog_state is None:
            context, page, dialog_state = await self._create_isolated_page()

        try:
            self._reset_dialog_state(dialog_state)
            await self._prime_payload(page, payload)
            await page.goto(url, wait_until="domcontentloaded", timeout=8000)
            await self._wait_for_page_settle(page)
            _, proof = await self._detect_xss(page, payload, dialog_state)
            if proof:
                return True, f"{source}: {proof}"
            return False, ""
        except Exception as e:
            self.logger.debug(f"URL XSS test failed for {url}: {e}")
            return False, ""
        finally:
            if owns_context and page is not None:
                await self.browser.close_page(page)
            if owns_context and context is not None:
                await self.browser.close_context(context)

    async def _test_dom_source(
        self,
        url: str,
        payload: str,
        source: str,
        setup: Optional[Dict[str, str]],
    ) -> Tuple[Optional[str], str]:
        context, page, dialog_state = await self._create_isolated_page()

        try:
            await self._prime_payload(page, payload)
            raw_response_reflected = False

            if self._source_is_server_visible(source):
                baseline_url = setup.get("baseline_url") if setup else None
                raw_response_reflected = await self._raw_response_reflects_payload(url, baseline_url, payload)

            if setup and "storage" in setup:
                storage_payload = json.dumps(setup["storage"])
                await page.add_init_script(
                    f"""
                    try {{
                        localStorage.setItem("xss_dom_payload", {storage_payload});
                        sessionStorage.setItem("xss_dom_payload", {storage_payload});
                    }} catch (e) {{}}
                    """
                )

            if setup and "window_name" in setup:
                await page.goto("about:blank")
                await page.evaluate("(value) => { window.name = value; }", setup["window_name"])

            await page.goto(url, wait_until="domcontentloaded", timeout=8000)

            if setup and "post_message" in setup:
                await page.evaluate("(value) => { window.postMessage(value, '*'); }", setup["post_message"])

            await self._wait_for_page_settle(page)
            proof_kind, proof = await self._detect_xss(page, payload, dialog_state)
            if proof_kind:
                if raw_response_reflected:
                    return "reflected", (
                        f"{source}: server reflected payload in raw response before client-side execution"
                    )
                return "dom", f"{source}: {proof}"
            return None, ""

        except Exception as e:
            self.logger.debug(f"DOM XSS test failed for {url} via {source}: {e}")
            return None, ""
        finally:
            await self.browser.close_page(page)
            await self.browser.close_context(context)

    async def _revisit_for_stored_xss(
        self,
        urls: List[str],
        canary: str,
        payload: str,
    ) -> Tuple[bool, str, str]:
        context, page, dialog_state = await self._create_isolated_page()
        try:
            for url in urls:
                is_vuln, proof = await self._test_url_execution(
                    url,
                    payload,
                    source=f"stored canary {canary}",
                    page=page,
                    dialog_state=dialog_state,
                )
                if is_vuln:
                    return True, proof, url
            return False, "", ""
        finally:
            await self.browser.close_page(page)
            await self.browser.close_context(context)

    async def _ensure_instrumentation(self, page: Page):
        if getattr(page, "_scanner_xss_instrumented", False):
            return
        await page.add_init_script(DOM_SINK_INSTRUMENTATION)
        setattr(page, "_scanner_xss_instrumented", True)

    async def _prime_payload(self, page: Page, payload: str):
        await self._ensure_instrumentation(page)
        escaped_payload = json.dumps(payload)
        await page.add_init_script(f"window.__xssExpectedPayload = {escaped_payload};")
        try:
            await page.evaluate(
                "(value) => { window.__xssExpectedPayload = value; window.__xssSinkHits = []; window.__xssHits = []; }",
                payload,
            )
        except Exception:
            pass

    async def _detect_xss(
        self,
        page: Page,
        payload: str,
        dialog_state: Dict[str, Any],
        canary: Optional[str] = None,
    ) -> Tuple[Optional[str], str]:
        if dialog_state["triggered"]:
            return "dialog", f"dialog triggered: {dialog_state['message']}"

        runtime_hits = await page.evaluate(
            """
            () => ({
                hits: window.__xssHits || [],
                sinks: window.__xssSinkHits || []
            })
            """
        )
        if runtime_hits.get("hits"):
            return "runtime_marker", f"runtime marker hit: {runtime_hits['hits'][0]}"
        if runtime_hits.get("sinks"):
            sink = runtime_hits["sinks"][0]
            return "sink", f"payload reached dangerous sink: {sink.get('sink')}"

        content = await page.content()
        if canary and canary in content:
            return "stored_canary", f"stored canary present in response: {canary}"
        if payload in content and ("<" in payload or ">" in payload):
            escaped_payload = payload.replace("<", "&lt;").replace(">", "&gt;")
            if escaped_payload not in content:
                return "dom_content", "payload found unescaped in DOM"

        return None, ""

    async def _wait_for_page_settle(self, page: Page):
        try:
            await page.wait_for_load_state("networkidle", timeout=1500)
        except Exception:
            pass
        try:
            await page.wait_for_timeout(150)
        except Exception:
            pass

    async def _get_session(self) -> aiohttp.ClientSession:
        if not self.session:
            headers = {"User-Agent": self.config.user_agent}
            headers.update(getattr(self.config, "extra_headers", {}) or {})
            timeout_ms = getattr(self.config, "timeout", 30000)
            self.session = aiohttp.ClientSession(
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=max(5, int(timeout_ms / 1000) + 5)),
            )
        return self.session

    async def _fetch_raw_response_body(self, url: str) -> str:
        session = await self._get_session()
        headers = {}
        cookie_header = await self.browser.cookie_header_for_url(url)
        if cookie_header:
            headers["Cookie"] = cookie_header

        async with session.get(
            url,
            headers=headers or None,
            proxy=getattr(self.config, "proxy", None),
            ssl=False,
        ) as response:
            return await response.text(errors="replace")

    async def _raw_response_reflects_payload(
        self,
        url: str,
        baseline_url: Optional[str],
        payload: str,
    ) -> bool:
        test_body = await self._fetch_raw_response_body(url)
        if payload not in test_body:
            return False
        if baseline_url and baseline_url != url:
            baseline_body = await self._fetch_raw_response_body(baseline_url)
            if payload in baseline_body:
                return False
        return True

    @staticmethod
    def _source_is_server_visible(source: str) -> bool:
        return source in {"location.search", "location.pathname"}

    @staticmethod
    def _dom_reflection_metadata(source: str) -> Tuple[str, str]:
        if source == "location.search":
            return "XSS (Reflected - GET)", "xss_dom"
        if source == "location.pathname":
            return "XSS (Reflected - Path)", "path segment"
        return "XSS (Reflected)", source

    async def _create_isolated_page(self) -> Tuple[Any, Page, Dict[str, Any]]:
        context = await self.browser.new_context_from_scan_state()
        page = await self.browser.new_page(context=context)
        dialog_state = {"triggered": False, "message": ""}

        async def on_dialog(dialog: Dialog):
            dialog_state["triggered"] = True
            dialog_state["message"] = dialog.message
            await dialog.dismiss()

        page.on("dialog", on_dialog)
        await self._ensure_instrumentation(page)
        return context, page, dialog_state

    @staticmethod
    def _reset_dialog_state(dialog_state: Dict[str, Any]):
        dialog_state["triggered"] = False
        dialog_state["message"] = ""

    def _find_frame(self, page: Page, frame_url: str) -> Optional[Frame]:
        if not frame_url:
            return page.main_frame

        for frame in page.frames:
            if frame.url == frame_url:
                return frame

        for frame in page.frames:
            if urlparse(frame.url)._replace(query="", fragment="") == urlparse(frame_url)._replace(query="", fragment=""):
                return frame

        return page.main_frame

    def _choose_submitter(self, form: FormInfo) -> Optional[FormSubmitter]:
        enabled = [submitter for submitter in form.submitters if not submitter.disabled]
        return enabled[0] if enabled else None

    def _safe_field_value(self, field: FormField) -> str:
        if field.value:
            return field.value
        if field.selected_options:
            return field.selected_options[0]
        if field.options:
            return field.options[0]
        if field.type == "email":
            return "scanner@example.test"
        if field.type == "url":
            return "https://example.test/"
        if field.type == "tel":
            return "1234567890"
        if field.type in {"number", "range"}:
            return "1"
        if field.type in {"date"}:
            return "2026-01-01"
        if field.type in {"datetime-local"}:
            return "2026-01-01T00:00"
        if field.type in {"time"}:
            return "00:00"
        if field.type in {"month"}:
            return "2026-01"
        if field.type in {"week"}:
            return "2026-W01"
        return "test"

    def _stored_payload(self, canary: str) -> str:
        return (
            f"<img src=x onerror=\"window.__xssHits=window.__xssHits||[];"
            f"window.__xssHits.push('{canary}')\">"
        )

    def _stored_revisit_urls(self, forms: List[FormInfo], pages: List[Dict[str, Any]]) -> List[str]:
        urls = []
        for page in pages:
            urls.append(page["url"])
        for form in forms:
            urls.append(form.page_url)
            urls.extend(form.occurrences)
        max_pages = getattr(self.config, "stored_xss_max_revisit_pages", 10)
        return list(dict.fromkeys(urls))[:max_pages]

    def _url_with_dom_query(self, url: str, payload: str) -> str:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        params["xss_dom"] = [payload]
        return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))

    def _url_with_dom_hash(self, url: str, payload: str) -> str:
        parsed = urlparse(url)
        return urlunparse(parsed._replace(fragment=payload))

    def _url_with_dom_path(self, url: str, payload: str) -> str:
        parsed = urlparse(url)
        base_path = parsed.path.rstrip("/")
        new_path = f"{base_path}/{quote(payload, safe='')}"
        return urlunparse(parsed._replace(path=new_path))

    def _add_vulnerability(
        self,
        vuln_type: str,
        url: str,
        parameter: str,
        payload: str,
        proof: str,
        method: str,
        **extra: Any,
    ):
        vuln = {
            "type": vuln_type,
            "url": url,
            "parameter": parameter,
            "payload": payload,
            "proof": proof,
            "method": method,
        }
        vuln.update(extra)
        dedupe_key = (
            vuln.get("type"),
            vuln.get("url"),
            vuln.get("parameter"),
            vuln.get("payload"),
        )
        if dedupe_key in self._seen_vulnerabilities:
            return
        self._seen_vulnerabilities.add(dedupe_key)
        self.vulnerabilities.append(vuln)
        self.logger.warning(f"{vuln_type} found: {parameter} on {url}")

    async def close(self):
        if self.session:
            await self.session.close()
            self.session = None
