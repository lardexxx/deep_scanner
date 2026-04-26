"""
Form field classification rules used by crawler and security tests.
"""

from scanner.models import FormField, XSSMode
from scanner.utils import looks_like_csrf_token


PRIMARY_XSS_INPUT_TYPES = {
    "text",
    "search",
    "email",
    "url",
    "tel",
    "password",
}

SECONDARY_XSS_INPUT_TYPES = {
    "hidden",
    "number",
    "date",
    "datetime-local",
    "month",
    "week",
    "time",
}


def classify_xss_mode(field: FormField) -> XSSMode:
    """Classify how aggressively an XSS tester should target a field."""
    tag = field.tag.lower()
    field_type = field.type.lower()

    if field.disabled:
        return "skip"

    if tag == "textarea":
        return "secondary" if field.readonly else "primary"

    if tag == "select":
        return "secondary"

    if tag != "input":
        return "skip"

    if field_type in PRIMARY_XSS_INPUT_TYPES:
        return "secondary" if field.readonly else "primary"

    if field_type in SECONDARY_XSS_INPUT_TYPES:
        return "secondary"

    return "skip"


def classify_form_field(field: FormField) -> FormField:
    """Populate derived security classifications on a form field."""
    field.xss_mode = classify_xss_mode(field)
    field.csrf_candidate = looks_like_csrf_token(field.name)
    return field
