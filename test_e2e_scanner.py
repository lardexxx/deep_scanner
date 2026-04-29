"""
End-to-end smoke test for the scanner against a local vulnerable test app.

The test app is intentionally vulnerable and only binds to localhost.
"""

import asyncio
import html
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List
from urllib.parse import parse_qs, unquote, urlparse

from scanner.browser_manager import BrowserManager
from scanner.config import Config
from scanner.crawler import Crawler
from scanner.csrf_tester import CSRFTester
from scanner.sqli_tester import SQLiTester
from scanner.xss_tester import XSSTester


STORED_COMMENTS: List[str] = []


class VulnerableTestApp(BaseHTTPRequestHandler):
    server_version = "ScannerE2E/1.0"

    def log_message(self, format, *args):
        return

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/":
            return self._html(
                """
                <h1>Scanner e2e</h1>
                <a href="/reflect?q=seed">reflected query</a>
                <a href="/form-reflect">reflected form</a>
                <a href="/stored-form">stored form</a>
                <a href="/stored-view">stored view</a>
                <a href="/dom">dom</a>
                <a href="/dom-reflect?xss_dom=seed">dom reflect query</a>
                <a href="/path-reflect">path reflect</a>
                <a href="/sqli?id=1">sqli</a>
                <a href="/csrf-form">csrf</a>
                """
            )

        if parsed.path == "/reflect":
            value = params.get("q", [""])[0]
            return self._html(f"<h1>Reflect</h1><div id='result'>{value}</div>")

        if parsed.path == "/form-reflect":
            return self._html(
                """
                <form id="reflect-form" action="/reflect" method="get">
                    <input id="reflect-q" name="q" type="text" value="seed">
                    <input type="hidden" name="context" value="search">
                    <button id="reflect-submit" name="action" value="search">Search</button>
                </form>
                """
            )

        if parsed.path == "/stored-form":
            return self._html(
                """
                <form id="stored-form" action="/stored-submit" method="post">
                    <input type="hidden" name="post_id" value="7">
                    <textarea id="comment" name="comment">hello</textarea>
                    <select name="category">
                        <option value="news">News</option>
                        <option value="blog" selected>Blog</option>
                    </select>
                    <input type="checkbox" name="published" value="yes" checked>
                    <button id="stored-submit" name="action" value="save">Save</button>
                </form>
                """
            )

        if parsed.path == "/stored-view":
            body = "".join(f"<article>{comment}</article>" for comment in STORED_COMMENTS)
            return self._html(f"<h1>Stored comments</h1>{body}")

        if parsed.path == "/dom":
            return self._html(
                """
                <div id="dom-output"></div>
                <script>
                const output = document.getElementById("dom-output");
                if (location.hash.length > 1) {
                    output.innerHTML = decodeURIComponent(location.hash.slice(1));
                }
                window.addEventListener("message", (event) => {
                    output.innerHTML = event.data;
                });
                </script>
                """
            )

        if parsed.path == "/dom-reflect":
            value = params.get("xss_dom", [""])[0]
            return self._html(f"<h1>Reflect DOM probe</h1><div id='reflect-dom'>{value}</div>")

        if parsed.path == "/path-reflect" or parsed.path.startswith("/path-reflect/"):
            reflected_path = unquote(parsed.path[len("/path-reflect"):].lstrip("/"))
            return self._html(f"<h1>Path reflect</h1><div id='path-reflect'>{reflected_path}</div>")

        if parsed.path == "/sqli":
            value = params.get("id", [""])[0]
            if "'" in value or '"' in value:
                return self._html("SQL syntax error MySQL near user input")
            return self._html(f"<h1>Item {html.escape(value)}</h1>")

        if parsed.path == "/csrf-form":
            return self._html(
                """
                <form id="csrf-form" action="/csrf-action" method="post">
                    <input type="hidden" name="account_id" value="42">
                    <input id="email" name="email" type="email" value="user@example.test">
                    <button id="csrf-submit" name="action" value="change_email">Change</button>
                </form>
                """
            )

        return self._html("not found", status=404)

    def do_POST(self):
        parsed = urlparse(self.path)
        data = self._read_form_body()

        if parsed.path == "/stored-submit":
            STORED_COMMENTS.append(data.get("comment", [""])[0])
            self.send_response(303)
            self.send_header("Location", "/stored-view")
            self.end_headers()
            return

        if parsed.path == "/csrf-action":
            return self._html("<h1>Email changed</h1><p>success</p>")

        return self._html("not found", status=404)

    def _read_form_body(self) -> Dict[str, List[str]]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return parse_qs(raw, keep_blank_values=True)

    def _html(self, body: str, status: int = 200):
        content = f"<!doctype html><html><body>{body}</body></html>".encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def start_test_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableTestApp)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}/"


async def run_e2e() -> Dict[str, int]:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logger = logging.getLogger("e2e")
    server, base_url = start_test_server()
    logger.info("Test app running at %s", base_url)

    config = Config(
        target_url=base_url,
        max_depth=2,
        max_pages=20,
        respect_robots=False,
        crawl_delay=0,
        render_wait_ms=0,
        headless=True,
        timeout=15000,
        sql_timeout=2,
        sql_concurrent=2,
    )
    config.xss_payloads_file = "missing-xss-payloads.txt"
    config.sqli_error_payloads_file = "missing-sqli-error-payloads.txt"
    config.sqli_time_payloads_file = "missing-sqli-time-payloads.txt"
    config.get_xss_payloads = lambda: ["<img src=x onerror=alert(1)>"]
    config.get_sqli_error_payloads = lambda: ["'"]
    config.get_sqli_time_payloads = lambda: ["' AND SLEEP(1)--"]
    config.dom_max_pages = 10
    config.dom_max_payloads = 1
    config.dom_stop_after_first = False

    browser = BrowserManager(config)
    sqli_tester = None
    csrf_tester = None

    try:
        await browser.start()

        crawler = Crawler(browser, base_url, config)
        pages, forms = await crawler.crawl()
        pages = sorted(pages, key=lambda page: ("/dom" not in page["url"], page["url"]))
        logger.info("Crawled pages=%s forms=%s", len(pages), len(forms))

        xss_tester = XSSTester(browser, logger, config)
        await xss_tester.test_all(pages, forms)

        sqli_tester = SQLiTester(logger, config)
        await sqli_tester.test_all(pages, forms)

        csrf_tester = CSRFTester(logger, config)
        await csrf_tester.test_all(forms, pages)

        summary = {
            "pages": len(pages),
            "forms": len(forms),
            "xss": len(xss_tester.vulnerabilities),
            "sqli": len(sqli_tester.vulnerabilities),
            "csrf": len(csrf_tester.vulnerabilities),
        }

        xss_types = {v["type"] for v in xss_tester.vulnerabilities}
        sqli_types = {v["type"] for v in sqli_tester.vulnerabilities}
        csrf_types = {v["type"] for v in csrf_tester.vulnerabilities}

        assert summary["pages"] >= 9, summary
        assert summary["forms"] >= 3, summary
        assert any("Reflected" in item for item in xss_types), xss_types
        assert any("DOM-based" in item for item in xss_types), xss_types
        assert any("Stored" in item for item in xss_types), xss_types
        assert any("SQLi" in item for item in sqli_types), sqli_types
        assert any("Missing anti-CSRF token" in item for item in csrf_types), csrf_types
        assert any(
            vuln["type"] == "XSS (Reflected - GET)"
            and vuln["parameter"] == "xss_dom"
            and "/dom-reflect" in vuln["url"]
            for vuln in xss_tester.vulnerabilities
        ), xss_tester.vulnerabilities
        assert any(
            vuln["type"] == "XSS (Reflected - Path)"
            and vuln["parameter"] == "path segment"
            and "/path-reflect/" in vuln["url"]
            for vuln in xss_tester.vulnerabilities
        ), xss_tester.vulnerabilities
        assert not any(
            vuln["type"] == "XSS (DOM-based)" and "/dom-reflect" in vuln["url"]
            for vuln in xss_tester.vulnerabilities
        ), xss_tester.vulnerabilities
        assert not any(
            vuln["type"] == "XSS (DOM-based)" and "/path-reflect/" in vuln["url"]
            for vuln in xss_tester.vulnerabilities
        ), xss_tester.vulnerabilities

        logger.info("E2E summary: %s", summary)
        return summary

    finally:
        if sqli_tester:
            await sqli_tester.close()
        if csrf_tester:
            await csrf_tester.close()
        await browser.close()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    result = asyncio.run(run_e2e())
    print(f"E2E OK: {result}")
