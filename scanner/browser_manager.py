"""
Browser manager for Playwright
Handles browser lifecycle, context creation, page pooling, and resource cleanup
"""
from scanner.config import Config
import asyncio
from typing import Optional, Dict, Any, List, Union
from playwright.async_api import (
    async_playwright,
    Playwright,
    Browser,
    BrowserContext,
    Page,
    Error as PlaywrightError
)
import logging


class BrowserManager:
    """Manages Playwright browser instances and contexts"""

    def __init__(self, config: Config):
        """
        Initialize browser manager

        Args:
            config: Scanner configuration
        """
        self.config = config
        self.headless = config.headless
        self.user_agent = config.user_agent
        self.proxy = config.proxy
        self.timeout = config.timeout
        self.max_contexts = config.max_contexts

        self.playwright: Optional[Playwright] = None
        self.browser: Optional[Browser] = None
        self.scan_context: Optional[BrowserContext] = None
        self.contexts: List[BrowserContext] = []
        self.context_semaphore: asyncio.Semaphore = None
        self._cm_loop: Optional[asyncio.AbstractEventLoop] = None
        self.logger = logging.getLogger(__name__)

    async def start(self) -> Browser:
        """Start the browser and initialize Playwright"""
        if self.browser:
            return self.browser

        self.logger.info(f"Starting browser (headless={self.headless})")

        try:
            self.playwright = await async_playwright().start()

            # Launch arguments for better performance and stealth
            launch_options = {
                "headless": self.headless,
                "args": [
                    "--disable-blink-features=AutomationControlled",
                ]
            }

            # Add proxy if specified
            if self.proxy:
                launch_options["proxy"] = {"server": self.proxy}

            self.browser = await self.playwright.chromium.launch(**launch_options)
            self.context_semaphore = asyncio.Semaphore(self.max_contexts)

            self.logger.info("Browser started successfully")
            return self.browser

        except Exception as e:
            self.logger.error(f"Failed to start browser: {e}")
            raise

    async def new_context(self, storage_state: Optional[Union[Dict, str]] = None,
                          extra_headers: Optional[Dict] = None) -> BrowserContext:
        """
        Create a new browser context (isolated session)

        Args:
            storage_state: Cookies/localStorage state to load
            extra_headers: Additional HTTP headers to send with every request

        Returns:
            BrowserContext: New isolated context
        """
        if not self.browser:
            await self.start()

        await self.context_semaphore.acquire()

        try:
            context_options = {
                "user_agent": self.user_agent,
                "viewport": {"width": 1920, "height": 1080},
                "ignore_https_errors": True,
                "java_script_enabled": True
            }

            """сейчас не передаем дополнительных опций:
            context = await self.new_context(
            storage_state={"cookies": [...], "origins": [...]},
            extra_headers={"Authorization": "Bearer token"}
            )
            """
            if storage_state:
                context_options["storage_state"] = storage_state

            if extra_headers:
                context_options["extra_http_headers"] = extra_headers

            context = await self.browser.new_context(**context_options)

            # Set default timeout
            context.set_default_timeout(self.timeout)

            self.contexts.append(context)
            self.logger.debug(f"Created new context (total: {len(self.contexts)})")
            return context

        except Exception as e:
            self.context_semaphore.release()
            self.logger.error(f"Failed to create context: {e}")
            raise

    async def get_scan_context(self) -> BrowserContext:
        """Return the shared scan context, preserving cookies/storage across pages."""
        if self.scan_context:
            return self.scan_context

        self.scan_context = await self.new_context(
            storage_state=self.config.storage_state,
            extra_headers=self.config.extra_headers or None,
        )
        self.logger.info("Created shared scan context")
        return self.scan_context

    async def new_scan_page(self) -> Page:
        """Create a page in the shared scan context."""
        context = await self.get_scan_context()
        return await self.new_page(context=context)

    async def new_context_from_scan_state(self) -> BrowserContext:
        """Create an isolated context initialized with current scan storage."""
        scan_context = await self.get_scan_context()
        storage_state = await scan_context.storage_state()
        return await self.new_context(
            storage_state=storage_state,
            extra_headers=self.config.extra_headers or None,
        )

    async def cookie_header_for_url(self, url: str) -> str:
        """Build a Cookie header for aiohttp-based testers from scan context cookies."""
        scan_context = await self.get_scan_context()
        cookies = await scan_context.cookies([url])
        return "; ".join(f"{cookie['name']}={cookie['value']}" for cookie in cookies)

    async def new_page(self, context: Optional[BrowserContext] = None) -> Page:
        """
        Create a new page within a context

        Args:
            context: Existing context to use, or None to create a new one

        Returns:
            Page: New page object
        """
        owns_context = context is None
        if owns_context:
            context = await self.new_context()

        try:
            page = await context.new_page()
            setattr(page, "_scanner_owned_context", context if owns_context else None)

            # Additional stealth: override navigator.webdriver
            await page.add_init_script("""
                Object.defineProperty(navigator, 'webdriver', {
                    get: () => undefined
                });
            """)

            return page

        except Exception as e:
            if owns_context:
                await self.close_context(context)
            self.logger.error(f"Failed to create page: {e}")
            raise

    async def close_page(self, page: Page):
        """Close a page and release its auto-created context."""
        owned_context = getattr(page, "_scanner_owned_context", None)
        try:
            if not page.is_closed():
                await page.close()
        finally:
            if owned_context:
                await self.close_context(owned_context)


    async def close_context(self, context: BrowserContext):
        """Close a specific context and release the semaphore"""
        if context in self.contexts:
            try:
                await context.close()
            except PlaywrightError:
                # Context may already be closed during shutdown races.
                pass
            finally:
                self.contexts.remove(context)
                if self.scan_context is context:
                    self.scan_context = None
                if self.context_semaphore is not None:
                    self.context_semaphore.release()
                self.logger.debug(f"Closed context (remaining: {len(self.contexts)})")

    async def close_all_contexts(self):
        """Close all open contexts"""
        for context in self.contexts[:]:  # iterate over copy
            await self.close_context(context)

    async def close(self):
        """Close browser and cleanup all resources"""
        self.logger.info("Closing browser and cleaning up resources")

        await self.close_all_contexts()

        if self.browser:
            await self.browser.close()
            self.browser = None

        if self.playwright:
            await self.playwright.stop()
            self.playwright = None

        self.logger.info("Browser closed")

    async def screenshot(self, page: Page, path: str, full_page: bool = False):
        """Take screenshot of a page (useful for evidence)"""
        try:
            await page.screenshot(path=path, full_page=full_page)
            self.logger.debug(f"Screenshot saved to {path}")
        except Exception as e:
            self.logger.error(f"Failed to take screenshot: {e}")

    async def get_page_content(self, url: str, wait_for_selector: Optional[str] = None) -> tuple[str, Page]:
        """
        Navigate to URL and return content with page object

        Returns:
            tuple: (html_content, page_object)
        """
        page = await self.new_page()
        try:
            await page.goto(url, wait_until="networkidle")

            if wait_for_selector:
                await page.wait_for_selector(wait_for_selector, timeout=self.timeout)

            content = await page.content()
            return content, page

        except Exception as e:
            await self.close_page(page)
            self.logger.error(f"Failed to get page content for {url}: {e}")
            raise

    def __enter__(self):
        """Context manager entry"""
        self._cm_loop = asyncio.new_event_loop()
        self._cm_loop.run_until_complete(self.start())
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit"""
        if self._cm_loop:
            try:
                self._cm_loop.run_until_complete(self.close())
            finally:
                self._cm_loop.close()
                self._cm_loop = None
