# XSS, SQLi, CSRF Vulnerability Scanner

A comprehensive web vulnerability scanner that detects Cross-Site Scripting (XSS), SQL Injection (SQLi), and Cross-Site Request Forgery (CSRF) vulnerabilities using Playwright and BeautifulSoup.

## Features

- **XSS Detection**: Reflected, Stored, and DOM-based XSS
- **SQLi Detection**: Error-based, Time-based, and Boolean-based blind SQL injection
- **CSRF Detection**: Missing tokens, weak tokens, missing Referer validation
- **Advanced Crawling**: JavaScript-rendered content, form extraction, robots.txt support
- **Multiple Report Formats**: HTML, JSON, XML
- **Asynchronous Architecture**: Fast concurrent scanning
- **Browser Automation**: Full DOM interaction with Playwright

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/yourusername/vuln-scanner.git
cd vuln-scanner