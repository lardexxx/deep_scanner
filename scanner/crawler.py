"""
Advanced web crawler using Playwright and BeautifulSoup
Handles dynamic content, form extraction, robots.txt, and duplicate detection
"""

import asyncio
import hashlib
from urllib.parse import urlparse, urljoin
from typing import Set, List, Dict, Any, Optional, Tuple
from datetime import datetime

from bs4 import BeautifulSoup
from playwright.async_api import Page, Error as PlaywrightError

from scanner.browser_manager import BrowserManager
from scanner.form_classifier import classify_form_field
from scanner.models import FormField, FormInfo, FormSubmitter
from scanner.utils import normalize_url, is_same_domain, extract_domain, clean_url
import logging
from scanner.config import Config


FORM_DISCOVERY_SCRIPT = r"""
() => {
    const cssPath = (element) => {
        if (!element || element.nodeType !== Node.ELEMENT_NODE) return "";
        if (element.id) return `#${CSS.escape(element.id)}`;

        const parts = [];
        let current = element;
        while (
            current &&
            current.nodeType === Node.ELEMENT_NODE &&
            current !== document.documentElement
        ) {
            let part = current.nodeName.toLowerCase();
            if (current.id) {
                part += `#${CSS.escape(current.id)}`;
                parts.unshift(part);
                break;
            }

            const parent = current.parentElement;
            if (parent) {
                const sameTagSiblings = Array.from(parent.children)
                    .filter((child) => child.nodeName === current.nodeName);
                if (sameTagSiblings.length > 1) {
                    part += `:nth-of-type(${sameTagSiblings.indexOf(current) + 1})`;
                }
            }

            parts.unshift(part);
            current = parent;
        }

        return parts.join(" > ");
    };

    const normalizedType = (element) => {
        const tag = element.tagName.toLowerCase();
        if (tag === "textarea") return "textarea";
        if (tag === "select") return "select";
        return (element.getAttribute("type") || element.type || "text").toLowerCase();
    };

    const resolveUrl = (value, fallback) => {
        try {
            return new URL(value || fallback, document.baseURI).href;
        } catch (e) {
            return fallback;
        }
    };

    const isSubmitter = (element) => {
        const tag = element.tagName.toLowerCase();
        const type = normalizedType(element);
        return (tag === "button" && (type === "submit" || type === "")) ||
            (tag === "input" && (type === "submit" || type === "image"));
    };

    const isDataField = (element) => {
        const tag = element.tagName.toLowerCase();
        const type = normalizedType(element);

        if (!["input", "textarea", "select"].includes(tag)) return false;
        if (["button", "reset", "submit", "image"].includes(type)) return false;
        return true;
    };

    return Array.from(document.forms).map((form, formIndex) => {
        const elements = Array.from(form.elements);

        const fields = elements
            .filter(isDataField)
            .map((element) => {
                const tag = element.tagName.toLowerCase();
                const options = tag === "select"
                    ? Array.from(element.options).map((option) => option.value || option.text)
                    : [];
                const selectedOptions = tag === "select"
                    ? Array.from(element.selectedOptions).map((option) => option.value || option.text)
                    : [];

                return {
                    name: element.name || "",
                    tag,
                    type: normalizedType(element),
                    value: element.value || "",
                    selector: cssPath(element),
                    options,
                    selected_options: selectedOptions,
                    disabled: !!element.disabled,
                    readonly: "readOnly" in element ? !!element.readOnly : false,
                    required: !!element.required,
                    checked: "checked" in element ? !!element.checked : false,
                    multiple: !!element.multiple
                };
            });

        const submitters = elements
            .filter(isSubmitter)
            .map((element) => ({
                name: element.name || "",
                value: element.value || "",
                type: normalizedType(element) || "submit",
                selector: cssPath(element),
                text: element.innerText || element.value || "",
                formaction: element.hasAttribute("formaction")
                    ? resolveUrl(element.getAttribute("formaction"), window.location.href)
                    : null,
                formmethod: element.getAttribute("formmethod"),
                formenctype: element.getAttribute("formenctype"),
                disabled: !!element.disabled
            }));

        return {
            page_url: window.location.href,
            frame_url: window.location.href,
            selector: cssPath(form),
            form_index: formIndex,
            id: form.id || "",
            name: form.getAttribute("name") || "",
            action: resolveUrl(form.getAttribute("action"), window.location.href),
            method: (form.getAttribute("method") || "get").toLowerCase(),
            enctype: form.getAttribute("enctype") || "application/x-www-form-urlencoded",
            fields,
            submitters
        };
    });
}
"""


class Crawler:
    """Web crawler with JavaScript rendering and form extraction"""

    def __init__(self, browser_manager: BrowserManager, base_url: str,
                 config: Config):
        """
        Initialize crawler

        Args:
            browser_manager: BrowserManager instance
            base_url: Starting URL
            max_depth: Maximum crawl depth
            max_pages: Maximum number of pages to crawl
            same_domain_only: Only crawl pages on same domain
            respect_robots: Respect robots.txt rules
            delay: Delay between requests in seconds
            exclude_patterns: URL patterns to exclude (regex)
        """
        self.browser = browser_manager
        self.base_url = base_url
        self.base_domain = extract_domain(base_url)
        self.max_depth = config.max_depth
        self.max_pages = config.max_pages
        self.same_domain_only = config.same_domain_only
        self.respect_robots = config.respect_robots
        self.delay = config.crawl_delay
        self.exclude_patterns = []  # Превращает каждый шаблон в “готовый поисковый шаблон”

        self.visited_urls: Set[str] = set() #множество обработанных url
        self.queue: Optional[asyncio.Queue] = None #общая очередь url на обход
        self.queued_urls: Set[str] = set() # поставлены в очередь, но не завершены
        self.pages: List[Dict[str, Any]] = []  # Store page metadata
        self.forms: List[FormInfo] = []
        self._forms_by_fingerprint: Dict[str, FormInfo] = {}
        self.disallowed_paths: Set[str] = set()
        self._state_lock: Optional[asyncio.Lock] = None
        self.logger = logging.getLogger(__name__)

    async def crawl(self) -> Tuple[List[Dict[str, Any]], List[FormInfo]]:
        """
        Start crawling from base URL

        Returns:
            Tuple of (pages_list, forms_list)
        """
        # Parse robots.txt if enabled
        if self.respect_robots:
            await self._parse_robots_txt()

        self.queue = asyncio.Queue()
        self.queued_urls.clear()
        self._state_lock = asyncio.Lock()

        # Start with base URL
        await self._enqueue_url(self.base_url, 0) #добавление в ассинхронную очередь

        worker_count = max(1, min(self.max_pages, self.browser.max_contexts))

        workers = []
        for worker_id in range(worker_count):
            workers.append(asyncio.create_task(self._crawl_worker(worker_id)))

        await self.queue.join()

        #когда заканивается очередь, передает список из None для каждого воркера
        for _ in workers:
            await self.queue.put(None)
        await asyncio.gather(*workers)

        self.logger.info(f"Crawling finished. Visited {len(self.visited_urls)} pages, found {len(self.forms)} forms")
        return self.pages, self.forms

    async def _enqueue_url(self, url: str, depth: int) -> bool:
        if not self.queue or self._state_lock is None:
            raise RuntimeError("Сканирование не инициализировано")

        async with self._state_lock:
            if url in self.visited_urls or url in self.queued_urls:
                return False
            if len(self.visited_urls) + len(self.queued_urls) >= self.max_pages:
                return False
            self.queued_urls.add(url)

        await self.queue.put((url, depth))
        self.logger.debug(f"Added to queue: {url} (depth {depth})")
        return True

    async def _crawl_worker(self, worker_id: int):
        """Process queued URLs with bounded concurrency."""
        while self.queue is not None:
            item = await self.queue.get()
            if item is None:
                self.queue.task_done()
                return

            url, depth = item
            try:
                if self._is_disallowed_by_robots(url):
                    self.logger.debug(f"Skipping disallowed by robots.txt: {url}")
                    continue

                self.logger.info(f"Crawling [{depth}] (worker {worker_id}): {url}")
                await self._crawl_page(url, depth)
                await asyncio.sleep(self.delay)  # Polite crawling
            except Exception as e:
                self.logger.error(f"Error crawling {url}: {e}")
            finally:
                if self._state_lock is not None:
                    async with self._state_lock:
                        self.queued_urls.discard(url)
                self.queue.task_done()

    async def _crawl_page(self, url: str, depth: int):
        """Crawl a single page and extract links and forms"""
        page = await self.browser.new_scan_page()
        start_time = datetime.now()

        try:
            # Navigate with networkidle to ensure dynamic content loads
            response = await page.goto(url, wait_until="networkidle", timeout=30000)
            status = response.status if response else 0

            # Get page content
            html = await page.content()
            soup = BeautifulSoup(html, 'lxml')

            # Store page info
            page_info = {
                'url': url,
                'depth': depth,
                'status': status,
                'title': soup.title.string.strip() if soup.title else '',
                'content_length': len(html),
                'crawl_time': start_time.isoformat()
            }
            self.pages.append(page_info)
            self.visited_urls.add(url)

            # Extract forms
            await self._extract_forms(url, page)

            # Extract links for further crawling
            if depth < self.max_depth:
                await self._extract_links(soup, url, depth + 1, page)

        except PlaywrightError as e:
            self.logger.warning(f"Playwright error on {url}: {e}")
        except Exception as e:
            self.logger.error(f"Unexpected error on {url}: {e}")
        finally:
            await self.browser.close_page(page)

    async def _extract_forms(self, page_url: str, page: Page):
        """Extract browser-native form models from every frame on the page."""
        raw_forms: List[Dict[str, Any]] = []

        for frame in page.frames:
            try:
                frame_forms = await frame.evaluate(FORM_DISCOVERY_SCRIPT)
                if frame_forms:
                    raw_forms.extend(frame_forms)
            except PlaywrightError as e:
                self.logger.debug(f"Failed to extract forms from frame {frame.url}: {e}")
            except Exception as e:
                self.logger.debug(f"Unexpected form extraction error in frame {frame.url}: {e}")

        for raw_form in raw_forms:
            form_info = self._build_form_info(raw_form, page_url)
            if not form_info:
                continue

            existing = self._forms_by_fingerprint.get(form_info.fingerprint)
            if existing:
                if page_url not in existing.occurrences:
                    existing.occurrences.append(page_url)
                self.logger.debug(
                    f"Duplicate form skipped: {form_info.method.upper()} {form_info.action} "
                    f"fingerprint={form_info.fingerprint}"
                )
                continue

            self._forms_by_fingerprint[form_info.fingerprint] = form_info
            self.forms.append(form_info)

            self.logger.debug(
                f"Found form: {form_info.method.upper()} {form_info.action} "
                f"selector={form_info.selector} fields={len(form_info.fields)} "
                f"primary={len(form_info.xss_primary_fields)} "
                f"secondary={len(form_info.xss_secondary_fields)} "
                f"hidden={len(form_info.hidden_fields)} "
                f"submitters={len(form_info.submitters)}"
            )

    def _build_form_info(self, raw_form: Dict[str, Any], page_url: str) -> Optional[FormInfo]:
        fields = []
        for raw_field in raw_form.get("fields", []):
            name = self._safe_str(raw_field.get("name"))
            if not name:
                continue

            field = FormField(
                name=name,
                tag=self._safe_str(raw_field.get("tag")).lower(),
                type=self._safe_str(raw_field.get("type")).lower() or "text",
                value=self._safe_str(raw_field.get("value")),
                selector=self._safe_str(raw_field.get("selector")),
                options=[self._safe_str(option) for option in raw_field.get("options", [])],
                selected_options=[self._safe_str(option) for option in raw_field.get("selected_options", [])],
                disabled=bool(raw_field.get("disabled")),
                readonly=bool(raw_field.get("readonly")),
                required=bool(raw_field.get("required")),
                checked=bool(raw_field.get("checked")),
                multiple=bool(raw_field.get("multiple")),
            )
            fields.append(classify_form_field(field))

        submitters = []
        for raw_submitter in raw_form.get("submitters", []):
            submitters.append(FormSubmitter(
                name=self._safe_str(raw_submitter.get("name")),
                value=self._safe_str(raw_submitter.get("value")),
                type=self._safe_str(raw_submitter.get("type")).lower() or "submit",
                selector=self._safe_str(raw_submitter.get("selector")),
                text=self._safe_str(raw_submitter.get("text")),
                formaction=self._optional_str(raw_submitter.get("formaction")),
                formmethod=self._optional_str(raw_submitter.get("formmethod")),
                formenctype=self._optional_str(raw_submitter.get("formenctype")),
                disabled=bool(raw_submitter.get("disabled")),
            ))

        if not fields and not submitters:
            return None

        action = self._safe_str(raw_form.get("action")) or page_url
        method = self._safe_str(raw_form.get("method")).lower() or "get"
        enctype = self._safe_str(raw_form.get("enctype")) or "application/x-www-form-urlencoded"
        frame_url = self._safe_str(raw_form.get("frame_url")) or page_url
        selector = self._safe_str(raw_form.get("selector"))

        fingerprint = self._fingerprint_form(action, method, enctype, fields, submitters)
        return FormInfo(
            page_url=page_url,
            frame_url=frame_url,
            selector=selector,
            form_index=int(raw_form.get("form_index", 0)),
            id=self._safe_str(raw_form.get("id")),
            name=self._safe_str(raw_form.get("name")),
            action=action,
            method=method,
            enctype=enctype,
            fields=fields,
            submitters=submitters,
            fingerprint=fingerprint,
            occurrences=[page_url],
        )

    def _fingerprint_form(self, action: str, method: str, enctype: str,
                          fields: List[FormField], submitters: List[FormSubmitter]) -> str:
        parsed_action = urlparse(action)
        action_key = f"{parsed_action.scheme}://{parsed_action.netloc}{parsed_action.path}?{parsed_action.query}"
        field_key = ",".join(sorted(f"{field.name}:{field.tag}:{field.type}" for field in fields))
        submitter_key = ",".join(sorted(
            f"{submitter.name}:{submitter.type}:{submitter.formmethod or ''}:{submitter.formaction or ''}"
            for submitter in submitters
        ))
        raw = "|".join([method, enctype, action_key, field_key, submitter_key])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def _safe_str(value: Any) -> str:
        if value is None:
            return ""
        return str(value)

    @staticmethod
    def _optional_str(value: Any) -> Optional[str]:
        if value is None:
            return None
        value = str(value)
        return value or None

    async def _extract_links(self, soup: BeautifulSoup, current_url: str, next_depth: int, page: Page):
        """Extract all links from page and add to queue"""
        links = set()

        # Static links from href
        for a in soup.find_all('a', href=True):
            href = a['href'].strip()
            if not href or href.startswith('#') or href.startswith('javascript:'):
                continue

            absolute_url = normalize_url(current_url, href)
            if not absolute_url:
                continue

            # Filter by domain
            if self.same_domain_only and not is_same_domain(absolute_url, self.base_url):
                continue

            # Remove fragments
            absolute_url = clean_url(absolute_url)

            if absolute_url not in self.visited_urls and absolute_url not in self.queued_urls:
                links.add(absolute_url)

        # Dynamic links via JavaScript (use Playwright to get all visible links)
        try:
            js_links = await page.evaluate('''
                () => {
                    const links = Array.from(document.querySelectorAll('a[href]'));
                    return links.map(a => a.href).filter(h => h && !h.startsWith('javascript:'));
                }
            ''')
            for link in js_links:
                if self.same_domain_only and not is_same_domain(link, self.base_url):
                    continue
                link = clean_url(link)
                if link not in self.visited_urls and link not in self.queued_urls:
                    links.add(link)
        except:
            pass

        # Add to queue in deterministic order; this matters when max_pages limits the crawl.
        for link in sorted(links):
            await self._enqueue_url(link, next_depth)

    async def _parse_robots_txt(self):
        """Parse robots.txt to get disallowed paths"""
        robots_url = urljoin(self.base_url, '/robots.txt')
        page = await self.browser.new_scan_page()
        try:
            response = await page.goto(robots_url, timeout=5000)
            if response and response.status == 200:
                content = await page.text_content('body')
                for line in content.splitlines():
                    line = line.strip().lower()
                    if line.startswith('disallow:'):
                        path = line[9:].strip()
                        if path and path != '/':
                            self.disallowed_paths.add(path)
                self.logger.info(f"Loaded robots.txt with {len(self.disallowed_paths)} disallowed paths")
        except:
            self.logger.debug("Failed to load robots.txt, continuing without restrictions")
        finally:
            await self.browser.close_page(page)

    def _is_disallowed_by_robots(self, url: str) -> bool:
        """Check if URL is disallowed by robots.txt"""
        if not self.disallowed_paths:
            return False

        parsed = urlparse(url)
        path = parsed.path

        for disallowed in self.disallowed_paths:
            if path.startswith(disallowed):
                return True
        return False

    def _is_excluded(self, url: str) -> bool:
        """Check if URL matches any exclude pattern"""
        for pattern in self.exclude_patterns:
            if pattern.search(url):
                return True
        return False
