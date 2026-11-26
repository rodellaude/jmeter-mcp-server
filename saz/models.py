"""Data models for Fiddler .saz parsing, transaction grouping, and correlation detection."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple


@dataclass
class SazSession:
    """Represents a single HTTP request/response session extracted from a Fiddler .saz archive."""

    session_id: str
    index: int
    method: str
    url: str
    scheme: str
    host: str
    port: Optional[int]
    path: str
    query_params: List[Tuple[str, str]] = field(default_factory=list)
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    content_type: str = ""
    status_code: int = 0
    reason_phrase: str = ""
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    response_content_type: str = ""
    comment: Optional[str] = None
    client_begin_request: Optional[datetime] = None
    client_done_response: Optional[datetime] = None
    duration_ms: Optional[float] = None
    has_set_cookie: bool = False
    is_static_asset: bool = False
    kept_static_reason: Optional[str] = None


@dataclass
class TransactionGroup:
    """A logical user step (JMeter TransactionController) formed from Fiddler session comments."""

    name: str
    sessions: List[SazSession] = field(default_factory=list)
    think_time_before_ms: int = 0

    @property
    def session_ids(self) -> List[str]:
        return [s.session_id for s in self.sessions]


@dataclass
class CorrelationCandidate:
    """A dynamic value extracted from an earlier response and reused in later request(s)."""

    variable_name: str
    raw_value: str
    source_session_id: str
    source_url: str
    source_location: str  # "json", "html_input", "meta_csrf", "response_header"
    extractor_type: str   # "json", "boundary", "regex"
    expression: str       # JSONPath (e.g. $.access_token) or regex pattern
    left_boundary: str = ""
    right_boundary: str = ""
    header_name: str = ""
    target_usages: List[Dict[str, str]] = field(default_factory=list)
    confidence: str = "high"


@dataclass
class SazArchiveSummary:
    """Summary metadata of a parsed .saz archive."""

    saz_path: str
    total_raw_sessions: int
    connect_tunnels_skipped: int
    static_assets_skipped: int
    static_assets_kept: int
    uncommented_skipped: int
    kept_sessions: int
    hosts: Dict[str, int]
    status_codes: Dict[int, int]
    transactions: List[TransactionGroup]
