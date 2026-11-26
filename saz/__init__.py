"""Fiddler .saz session archive parsing, correlation discovery, and JMeter .jmx generation/enhancement."""

from saz.models import (
    CorrelationCandidate,
    SazArchiveSummary,
    SazSession,
    TransactionGroup,
)
from saz.parser import parse_saz, group_sessions_into_transactions, summarize_saz
from saz.correlator import detect_correlations
from saz.jmx_builder import (
    build_jmx_from_saz,
    enhance_jmx_from_saz,
    inspect_jmx_plan,
)

__all__ = [
    "CorrelationCandidate",
    "SazArchiveSummary",
    "SazSession",
    "TransactionGroup",
    "parse_saz",
    "group_sessions_into_transactions",
    "summarize_saz",
    "detect_correlations",
    "build_jmx_from_saz",
    "enhance_jmx_from_saz",
    "inspect_jmx_plan",
]
