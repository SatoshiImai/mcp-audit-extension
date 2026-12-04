"""Tests for the retrieval of a linked resource in a read (§6.3, §6.6, §7.7, §11.4)."""

import hashlib

import pytest

from auditable_mcp.amcp import AmcpAbortedError, AmcpSession, DeterministicDeps
from auditable_mcp.content import content_entries, item_bytes, wtf8
from auditable_mcp.host import AuditHost
from auditable_mcp.in_process import InProcessTransport
from auditable_mcp.verify import verify_ledger

CALL = '0198f3a2-5c1e-7000-8000-00000000c000'
READ = '0198f3a2-5c1e-7000-8000-00000000c001'
OTHER = '0198f3a2-5c1e-7000-8000-00000000c002'
TARGET = {'kind': 'resource', 'ref': 'doc-1'}
ITEMS = [{'uri': 'janus://answer/1', 'text': '査定標準'}, {'uri': 'janus://answer/1', 'blob': 'AAEC'}]


def _read_host(origin: str = CALL) -> AuditHost:
    """A host with a read's session open, naming its origin call."""
    host = AuditHost('t#r')
    host.open_session(READ, origin=origin)
    return host


def _session(host: AuditHost, origin: str | None = CALL) -> AmcpSession:
    """The tool's session for the read."""
    return AmcpSession(InProcessTransport(host), READ, DeterministicDeps(), origin=origin)


def test_a_retrieval_records_its_origin_and_the_digest_of_each_item() -> None:
    """The attempt and the outcome carry the origin; the success outcome reports each item's digest and size."""
    host = _read_host()
    served = _session(host).retrieve(TARGET, lambda: ITEMS)
    host.close_session(READ, content=served)

    attempt, outcome = (r.event for r in host.records())
    assert attempt['origin'] == CALL and outcome['origin'] == CALL
    assert outcome['contents'] == [
        {'hash': 'sha256:' + hashlib.sha256('査定標準'.encode()).hexdigest(), 'size': 12},
        {'hash': 'sha256:' + hashlib.sha256(b'AAEC').hexdigest(), 'size': 4},
    ]
    assert host.anomalies() == []


def test_content_that_differs_from_the_sealed_outcome_is_recorded() -> None:
    """The host checks what it received against the sealed retrieval outcome (§7.7)."""
    host = _read_host()
    _session(host).retrieve(TARGET, lambda: ITEMS)
    host.close_session(READ, content=[{'uri': 'janus://answer/1', 'text': 'something else'}, ITEMS[1]])

    assert [a.kind for a in host.anomalies()] == ['content-mismatch']


def test_content_with_no_sealed_retrieval_outcome_is_recorded() -> None:
    """Content that arrived without a sealed success retrieval outcome is a mismatch (§7.7)."""
    host = _read_host()
    host.close_session(READ, content=ITEMS)

    assert [a.kind for a in host.anomalies()] == ['content-mismatch']


def test_a_refused_read_with_no_content_records_nothing() -> None:
    """A read that served nothing after a refusal is not a content mismatch (§7.7, §10.4)."""
    host = _read_host()
    host.unavailable = True
    with pytest.raises(AmcpAbortedError):
        _session(host).retrieve(TARGET, lambda: ITEMS)
    host.unavailable = False
    host.close_session(READ, content=[])

    assert host.anomalies() == []


def test_an_origin_other_than_the_sessions_is_rejected() -> None:
    """An attempt whose origin is not the one the host sent is a replay (§6.3)."""
    host = _read_host()
    with pytest.raises(AmcpAbortedError):
        _session(host, origin=OTHER).retrieve(TARGET, lambda: ITEMS)

    assert any(a.kind == 'replay-detected' and 'origin' in a.detail for a in host.anomalies())


def test_an_origin_in_a_calls_session_is_rejected() -> None:
    """A tools/call's session takes no origin at all (§6.3)."""
    host = AuditHost('t#r')
    host.open_session(READ)
    with pytest.raises(AmcpAbortedError):
        _session(host).retrieve(TARGET, lambda: ITEMS)

    assert any(a.kind == 'replay-detected' for a in host.anomalies())


def test_a_second_retrieval_in_one_read_is_rejected() -> None:
    """A read has one retrieval (§6.3)."""
    host = _read_host()
    session = _session(host)
    session.retrieve(TARGET, lambda: ITEMS)
    with pytest.raises(AmcpAbortedError):
        session.retrieve(TARGET, lambda: ITEMS)

    assert any('second retrieval' in a.detail for a in host.anomalies())


def test_an_origin_equal_to_its_own_session_is_schema_invalid() -> None:
    """`origin` names another session (§6.3, §7.1 step 1)."""
    host = _read_host(origin=READ)
    with pytest.raises(AmcpAbortedError):
        _session(host, origin=READ).retrieve(TARGET, lambda: ITEMS)

    assert any(a.kind == 'schema-invalid' for a in host.anomalies())


def test_a_retrieval_needs_a_reads_session() -> None:
    """A session without an origin is a call's, which has no retrieval."""
    with pytest.raises(ValueError):
        _session(AuditHost('t#r'), origin=None).retrieve(TARGET, lambda: ITEMS)


def test_the_verifier_reports_two_retrievals_in_one_session() -> None:
    """From the ledger alone, one session holds at most one retrieval attempt id (§11.4)."""
    host = _read_host()
    _session(host).retrieve(TARGET, lambda: ITEMS)
    records = host.records()
    forged = records[0].event | {'id': '00000000-0000-4000-8000-00000000ffff'}
    host.ledger.append(forged, '2026-07-15T00:09:00.000Z', None)

    report = verify_ledger(host.records())
    assert any(i.kind == 'replay-detected' and 'more than one retrieval' in i.detail for i in report.issues)


def test_wtf8_joins_a_surrogate_pair_and_keeps_a_lone_surrogate() -> None:
    """Every string has bytes (§6.6)."""
    assert wtf8('😀') == '\U0001f600'.encode()
    assert wtf8('x\ud800y') == b'x\xed\xa0\x80y'


def test_an_item_with_neither_text_nor_blob_has_no_bytes() -> None:
    """A content item carries a text or a blob."""
    with pytest.raises(ValueError):
        item_bytes({'uri': 'x'})
    assert content_entries([]) == []
