"""
Shared data models for crawler discovery results.
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Literal, Optional


XSSMode = Literal["primary", "secondary", "skip"]


@dataclass
class FormField:
    """A data-bearing form control."""

    name: str
    tag: str
    type: str
    value: str = ""
    selector: str = ""
    options: List[str] = field(default_factory=list)
    selected_options: List[str] = field(default_factory=list)

    disabled: bool = False
    readonly: bool = False
    required: bool = False
    checked: bool = False
    multiple: bool = False

    xss_mode: XSSMode = "skip"
    csrf_candidate: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FormSubmitter:
    """A submit control that may affect form action, method, or payload."""

    name: str = ""
    value: str = ""
    type: str = "submit"
    selector: str = ""
    text: str = ""

    formaction: Optional[str] = None
    formmethod: Optional[str] = None
    formenctype: Optional[str] = None
    disabled: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FormInfo:
    """A discovered browser form and its test-relevant metadata."""

    page_url: str
    frame_url: str
    selector: str
    form_index: int

    action: str
    method: str
    enctype: str

    fields: List[FormField]
    submitters: List[FormSubmitter]
    fingerprint: str

    id: str = ""
    name: str = ""
    occurrences: List[str] = field(default_factory=list)

    @property
    def xss_primary_fields(self) -> List[FormField]:
        return [field for field in self.fields if field.xss_mode == "primary"]

    @property
    def xss_secondary_fields(self) -> List[FormField]:
        return [field for field in self.fields if field.xss_mode == "secondary"]

    @property
    def hidden_fields(self) -> List[FormField]:
        return [field for field in self.fields if field.type == "hidden"]

    @property
    def csrf_fields(self) -> List[FormField]:
        return [field for field in self.fields if field.csrf_candidate]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
