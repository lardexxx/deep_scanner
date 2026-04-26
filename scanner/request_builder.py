"""
Build browser-like HTTP requests from discovered form snapshots.
"""

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl

from scanner.models import FormField, FormInfo, FormSubmitter


FormPairs = List[Tuple[str, str]]


@dataclass
class RequestTarget:
    """A normalized HTTP request derived from a form submit."""

    url: str
    method: str
    enctype: str
    data: FormPairs = field(default_factory=list)
    source_form: Optional[FormInfo] = None
    submitter: Optional[FormSubmitter] = None


class FormRequestBuilder:
    """Apply browser successful-control rules to a FormInfo snapshot."""

    def build(
        self,
        form: FormInfo,
        overrides: Optional[Dict[str, str]] = None,
        exclude_names: Optional[Set[str]] = None,
        submitter: Optional[FormSubmitter] = None,
    ) -> RequestTarget:
        submitter = submitter or self.choose_submitter(form)
        overrides = overrides or {}
        exclude_names = exclude_names or set()

        action = self.resolve_action(form, submitter)
        method = self.resolve_method(form, submitter)
        enctype = self.resolve_enctype(form, submitter)
        pairs = self.build_successful_controls(form, overrides, exclude_names, submitter)

        if method == "get":
            return RequestTarget(
                url=self._url_with_query(action, pairs),
                method=method,
                enctype=enctype,
                data=[],
                source_form=form,
                submitter=submitter,
            )

        return RequestTarget(
            url=action,
            method=method,
            enctype=enctype,
            data=pairs,
            source_form=form,
            submitter=submitter,
        )

    def build_successful_controls(
        self,
        form: FormInfo,
        overrides: Dict[str, str],
        exclude_names: Set[str],
        submitter: Optional[FormSubmitter],
    ) -> FormPairs:
        pairs: FormPairs = []
        for field in form.fields:
            if not self.is_successful_field(field, exclude_names):
                continue

            if field.name in overrides:
                pairs.append((field.name, overrides[field.name]))
                continue

            for value in self.values_for_field(field):
                pairs.append((field.name, value))

        if submitter and self.is_successful_submitter(submitter, exclude_names):
            pairs.append((submitter.name, submitter.value))

        return pairs

    def is_successful_field(self, field: FormField, exclude_names: Set[str]) -> bool:
        if field.disabled or not field.name or field.name in exclude_names:
            return False
        if field.type in {"submit", "button", "reset", "image", "file"}:
            return False
        if field.type in {"checkbox", "radio"}:
            return field.checked
        return True

    def is_successful_submitter(self, submitter: FormSubmitter, exclude_names: Set[str]) -> bool:
        return bool(submitter.name and not submitter.disabled and submitter.name not in exclude_names)

    def values_for_field(self, field: FormField) -> List[str]:
        if field.tag == "select":
            if field.selected_options:
                return field.selected_options if field.multiple else [field.selected_options[0]]
            if field.options:
                return [field.options[0]]
            return [""]
        if field.type in {"checkbox", "radio"}:
            return [field.value or "on"]
        return [self.safe_field_value(field)]

    def safe_field_value(self, field: FormField) -> str:
        if field.value:
            return field.value
        if field.type == "email":
            return "scanner@example.test"
        if field.type == "url":
            return "https://example.test/"
        if field.type == "tel":
            return "1234567890"
        if field.type in {"number", "range"}:
            return "1"
        if field.type == "date":
            return "2026-01-01"
        if field.type == "datetime-local":
            return "2026-01-01T00:00"
        if field.type == "time":
            return "00:00"
        if field.type == "month":
            return "2026-01"
        if field.type == "week":
            return "2026-W01"
        return "test"

    def choose_submitter(self, form: FormInfo) -> Optional[FormSubmitter]:
        for submitter in form.submitters:
            if not submitter.disabled:
                return submitter
        return None

    def resolve_action(self, form: FormInfo, submitter: Optional[FormSubmitter]) -> str:
        return (submitter.formaction if submitter and submitter.formaction else form.action) or form.page_url

    def resolve_method(self, form: FormInfo, submitter: Optional[FormSubmitter]) -> str:
        method = submitter.formmethod if submitter and submitter.formmethod else form.method
        return (method or "get").lower()

    def resolve_enctype(self, form: FormInfo, submitter: Optional[FormSubmitter]) -> str:
        return (
            submitter.formenctype
            if submitter and submitter.formenctype
            else form.enctype
        ) or "application/x-www-form-urlencoded"

    def data_as_dict(self, pairs: Iterable[Tuple[str, str]]) -> Dict[str, str]:
        """Collapse form pairs for legacy callers that cannot handle repeated names."""
        data: Dict[str, str] = {}
        for name, value in pairs:
            data[name] = value
        return data

    def _url_with_query(self, url: str, pairs: FormPairs) -> str:
        parsed = urlparse(url)
        existing = parse_qsl(parsed.query, keep_blank_values=True)
        query = urlencode(existing + pairs, doseq=True)
        return urlunparse(parsed._replace(query=query))
