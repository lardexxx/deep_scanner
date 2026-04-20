"""
Advanced web crawler using Playwright and BeautifulSoup
Handles dynamic content, form extraction, robots.txt, and duplicate detection
"""

import asyncio
import re
from urllib.parse import urlparse, urljoin, urlunparse
from typing import Set, List, Dict, Any, Optional, Tuple
from datetime import datetime

from bs4 import BeautifulSoup
from playwright.async_api import Page, Error as PlaywrightError

from scanner.browser_manager import BrowserManager
from scanner.utils import normalize_url, is_same_domain, extract_domain, clean_url
import logging
from scanner.config import Config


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
        self.forms: List[Dict[str, Any]] = []
        self.disallowed_paths: Set[str] = set()
        self._state_lock: Optional[asyncio.Lock] = None
        self.logger = logging.getLogger(__name__)

    async def crawl(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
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
        page = await self.browser.new_page()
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
            await self._extract_forms(soup, url, page)

            # Extract links for further crawling
            if depth < self.max_depth:
                await self._extract_links(soup, url, depth + 1, page)

        except PlaywrightError as e:
            self.logger.warning(f"Playwright error on {url}: {e}")
        except Exception as e:
            self.logger.error(f"Unexpected error on {url}: {e}")
        finally:
            await self.browser.close_page(page)

    async def _extract_forms(self, soup: BeautifulSoup, page_url: str, page: Page):
        """Extract all forms from the page with their inputs"""
        for form_index, form in enumerate(soup.find_all('form')):
            form_info = self._parse_form_element(form, page_url)
            if not form_info:
                continue

            # Try to get dynamic form action from JS (if action is empty)
            if not form_info['action']:
                # Use Playwright to get the actual form action from DOM
                try:
                    js_action = await page.evaluate('''
                        (index) => {
                            const form = document.forms[index];
                            if (form && form.action) return form.action;
                            return null;
                        }
                    ''', form_index)
                    if js_action:
                        form_info['action'] = js_action
                except:
                    pass

            # Default to current URL if still empty
            if not form_info['action']:
                form_info['action'] = page_url

            # Extract hidden inputs (csrf tokens etc)
            hidden_inputs = []
            for inp in form.find_all('input', type='hidden'):
                name = inp.get('name')
                value = inp.get('value', '')
                if name:
                    hidden_inputs.append({'name': name, 'value': value})
            form_info['hidden_inputs'] = hidden_inputs

            self.forms.append(form_info)
            self.logger.debug(
                f"Found form: action={form_info['action']}, method={form_info['method']}, fields={len(form_info['inputs'])}")

    def _parse_form_element(self, form, page_url: str) -> Optional[Dict[str, Any]]:
        """Parse a BeautifulSoup form element into a dictionary"""
        action = form.get('action', '')
        if action:
            action = urljoin(page_url, action)

        method = form.get('method', 'get').lower()
        enctype = form.get('enctype', 'application/x-www-form-urlencoded')

        inputs = []
        for field in form.find_all(['input', 'textarea', 'select']):
            name = field.get('name')
            if not name:
                continue

            field_type = field.get('type', 'text')
            field_value = field.get('value', '')

            # For select, get possible options
            options = []
            if field.name == 'select':
                for option in field.find_all('option'):
                    opt_value = option.get('value', option.text.strip())
                    options.append(opt_value)

            inputs.append({
                'name': name,
                'type': field_type,
                'value': field_value,
                'options': options if options else None
            })

        if not inputs:
            return None

        return {
            'action': action,
            'method': method,
            'enctype': enctype,
            'inputs': inputs,
            'original_page': page_url
        }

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

        # Add to queue
        for link in links:
            await self._enqueue_url(link, next_depth)

    async def _parse_robots_txt(self):
        """Parse robots.txt to get disallowed paths"""
        robots_url = urljoin(self.base_url, '/robots.txt')
        page = await self.browser.new_page()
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
