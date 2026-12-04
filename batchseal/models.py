"""Canonical rail-agnostic data models for BatchSeal."""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass(frozen=True)
class PaymentEntry:
    """Normalized outbound payment instruction across any supported rail."""

    rail: str
    batch_id: str
    entry_index: int
    sec_or_scheme: str
    entry_description: str
    direction: str  # CREDIT | DEBIT | UNKNOWN
    payee_id: str
    payee_name: str
    bank_id: str
    account_id: str
    amount_minor: int  # Integer minor units (cents/pence) to avoid float drift
    currency: str
    effective_date: str
    trace_or_e2e_id: str

    @property
    def amount_cents(self) -> int:
        """Backwards-compatible alias for amount_minor."""
        return self.amount_minor


@dataclass
class ParsedPaymentFile:
    """Parsed payment file container with structural and rail-compliance diagnostics."""

    rail: str
    file_sha256: str
    entries: List[PaymentEntry]
    structural_errors: List[str] = field(default_factory=list)
    rail_warnings: List[str] = field(default_factory=list)

    @property
    def nacha_2026_warnings(self) -> List[str]:
        """Backwards-compatible alias for rail_warnings."""
        return self.rail_warnings


@dataclass
class Finding:
    """Single deterministic rule violation or advisory."""

    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    entry_index: Optional[int]
    payee_name: str
    message: str


@dataclass
class PreFlightReport:
    """Result of executing the 10-rule BatchSeal pre-flight engine."""

    decision: str  # PASS | HOLD_FOR_APPROVAL | BLOCK_FAIL_CLOSED
    rail: str
    file_sha256: str
    lockfile_head_hash: str
    entry_count: int
    total_credit_minor: int
    total_debit_minor: int
    findings: List[Finding]
    elapsed_ms: float

    @property
    def total_credit_cents(self) -> int:
        return self.total_credit_minor

    @property
    def total_debit_cents(self) -> int:
        return self.total_debit_minor
