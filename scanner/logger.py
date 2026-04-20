"""
Logging module for the vulnerability scanner
Provides colored console output and file logging with rotation
"""

import logging
import sys
from pathlib import Path
from datetime import datetime
from typing import Optional


# ANSI color codes for colored output
class Colors:
    RESET = '\033[0m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    GRAY = '\033[90m'
    BOLD = '\033[1m'


class ColoredFormatter(logging.Formatter):
    """Custom formatter with color support for console output"""

    COLOR_MAP = {
        logging.DEBUG: Colors.GRAY,
        logging.INFO: Colors.GREEN,
        logging.WARNING: Colors.YELLOW,
        logging.ERROR: Colors.RED,
        logging.CRITICAL: Colors.RED + Colors.BOLD,
    }

    def format(self, record):
        # Add color to level name
        level_color = self.COLOR_MAP.get(record.levelno, Colors.WHITE)
        original_levelname = record.levelname
        record.levelname = f"{level_color}{original_levelname}{Colors.RESET}"

        # Add color to module name
        module_color = Colors.CYAN
        original_module = record.name
        record.name = f"{module_color}{original_module}{Colors.RESET}"

        result = super().format(record)

        # Restore original values
        record.levelname = original_levelname
        record.name = original_module

        return result


class FileFormatter(logging.Formatter):
    """Simple formatter for file output (no colors)"""

    def format(self, record):
        # Add timestamp in ISO format
        record.timestamp = datetime.now().isoformat()
        return super().format(record)


def setup_logger(verbose: bool = False, log_file: Optional[str] = None) -> logging.Logger:
    """
    Setup and configure logger for the scanner

    Args:
        verbose: Enable debug logging if True
        log_file: Path to log file (optional)

    Returns:
        Configured logger instance
    """
    logger = logging.getLogger('vuln_scanner')
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    # Clear any existing handlers
    logger.handlers.clear()

    # Console handler with colors
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    console_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    console_formatter = ColoredFormatter(console_format, datefmt='%H:%M:%S')
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    # File handler (if specified)
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        file_handler = logging.FileHandler(log_path, encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        file_format = '%(timestamp)s - %(name)s - %(levelname)s - %(message)s'
        file_formatter = FileFormatter(file_format, datefmt='%Y-%m-%d %H:%M:%S')
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

    return logger


def get_logger(name: str) -> logging.Logger:
    """
    Get a child logger with specific name

    Args:
        name: Logger name (typically __name__)

    Returns:
        Logger instance
    """
    return logging.getLogger(f'vuln_scanner.{name}')