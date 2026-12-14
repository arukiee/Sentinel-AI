import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from backend.app.schemas.threat import ApprovedFinding, Review, ReviewRequest, ThreatAnalysisResponse
from backend.app.services.threat_service import utc_timestamp


DEFAULT_DB = Path(__file__).resolve().parents[2] / "data" / "investigations.sqlite3"


class AlreadyReviewed(Exception):
    pass


@contextmanager
def database():
    path = Path(os.environ.get("SENTINEL_DB_PATH", DEFAULT_DB))
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, report TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS reviews (
                sequence INTEGER PRIMARY KEY,
                investigation_id TEXT UNIQUE NOT NULL REFERENCES investigations(id),
                review TEXT NOT NULL
            )
        """)
        yield connection


def save_report(report: ThreatAnalysisResponse) -> None:
    with database() as connection:
        connection.execute(
            "INSERT INTO investigations VALUES (?, ?, ?)",
            (report.investigation_id, report.created_at, report.model_dump_json()),
        )


def read_report(row: sqlite3.Row) -> ThreatAnalysisResponse:
    report = ThreatAnalysisResponse.model_validate_json(row["report"])
    if row["review"]:
        report.review = Review.model_validate_json(row["review"])
        report.status = {"approve": "approved", "reject": "rejected"}[report.review.decision]
    return report


def get_report(investigation_id: str) -> ThreatAnalysisResponse | None:
    with database() as connection:
        row = connection.execute("""
            SELECT report, review FROM investigations
            LEFT JOIN reviews ON investigation_id = id WHERE id = ?
        """, (investigation_id,)).fetchone()
    return read_report(row) if row else None


def list_reports(limit: int, offset: int) -> list[ThreatAnalysisResponse]:
    with database() as connection:
        rows = connection.execute("""
            SELECT report, review FROM investigations
            LEFT JOIN reviews ON investigation_id = id
            ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
        """, (limit, offset)).fetchall()
    return [read_report(row) for row in rows]


def list_approved_findings(after: int, limit: int) -> list[ApprovedFinding]:
    with database() as connection:
        rows = connection.execute("""
            SELECT sequence, id AS investigation_id,
                json_extract(report, '$.input_type') AS input_type,
                json_extract(report, '$.risk_level') AS risk_level,
                json_extract(review, '$.reviewed_at') AS approved_at
            FROM reviews JOIN investigations ON investigation_id = id
            WHERE sequence > ? AND json_extract(review, '$.decision') = 'approve'
            ORDER BY sequence LIMIT ?
        """, (after, limit)).fetchall()
    return [ApprovedFinding(**dict(row)) for row in rows]


def review_report(investigation_id: str, request: ReviewRequest) -> ThreatAnalysisResponse | None:
    review = Review(**request.model_dump(), reviewed_at=utc_timestamp())
    with database() as connection:
        connection.execute("BEGIN IMMEDIATE")
        original = connection.execute(
            "SELECT id FROM investigations WHERE id = ?", (investigation_id,)
        ).fetchone()
        if original is None:
            return None
        inserted = connection.execute("""
            INSERT INTO reviews (investigation_id, review) VALUES (?, ?)
            ON CONFLICT (investigation_id) DO NOTHING
        """, (investigation_id, review.model_dump_json()))
        if inserted.rowcount == 0:
            stored = connection.execute(
                "SELECT review FROM reviews WHERE investigation_id = ?", (investigation_id,)
            ).fetchone()
            previous = Review.model_validate_json(stored["review"])
            if previous.decision != request.decision or previous.note != request.note:
                raise AlreadyReviewed
    return get_report(investigation_id)
