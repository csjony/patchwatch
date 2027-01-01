"""Tracks each finding from the scan that found it to the commit that fixed it.

A finding is matched across scans by its fingerprint. Each scan moves findings through:

    open ──(gone from a scan)──▶ fixed ──(back in a later scan)──▶ open (reopened)
      │
      ├──(reviewer: accepted risk, until a date)──▶ accepted ──(date passes)──▶ open
      └──(reviewer: false positive)──▶ false_positive

Every change is an event, so the history of a finding can be shown and audited.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    select,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship
from sqlalchemy.pool import StaticPool

from .models import SLA_DAYS, Finding, Severity

OPEN, FIXED, ACCEPTED, FALSE_POSITIVE = "open", "fixed", "accepted", "false_positive"
EXPIRED = "The accepted risk ran out; the finding is open again."


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    commit: Mapped[str] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(String(200), default="")
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Issue(Base):
    __tablename__ = "issues"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(40))
    rule_id: Mapped[str] = mapped_column(String(200))
    scanner: Mapped[str] = mapped_column(String(40))
    severity: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    path: Mapped[str] = mapped_column(String(500))
    line: Mapped[int] = mapped_column(Integer)
    snippet: Mapped[str] = mapped_column(Text)
    message: Mapped[str] = mapped_column(Text)
    fix: Mapped[str] = mapped_column(Text, default="")
    cwe: Mapped[str] = mapped_column(String(100), default="")
    status: Mapped[str] = mapped_column(String(20), default=OPEN, index=True)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    due: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    fixed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    accepted_until: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    events: Mapped[list[Event]] = relationship(order_by="Event.id", cascade="all, delete-orphan")

    def overdue(self, now: dt.datetime) -> bool:
        return self.status == OPEN and _aware(self.due) < now

    def as_dict(self, now: dt.datetime) -> dict[str, Any]:
        return {
            "id": self.id, "fingerprint": self.fingerprint, "rule_id": self.rule_id, "scanner": self.scanner,
            "severity": Severity(self.severity).label, "title": self.title, "path": self.path, "line": self.line,
            "snippet": self.snippet, "message": self.message, "fix": self.fix, "cwe": self.cwe,
            "status": self.status, "first_seen": _iso(self.first_seen), "last_seen": _iso(self.last_seen),
            "due": _iso(self.due), "fixed_at": _iso(self.fixed_at), "accepted_until": _iso(self.accepted_until),
            "reason": self.reason, "overdue": self.overdue(now),
            "events": [{"at": _iso(e.at), "kind": e.kind, "actor": e.actor, "note": e.note} for e in self.events],
        }


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    issue_id: Mapped[int] = mapped_column(ForeignKey("issues.id"), index=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(200), default="patchwatch")
    note: Mapped[str] = mapped_column(Text, default="")


def _aware(d: dt.datetime) -> dt.datetime:
    return d if d.tzinfo else d.replace(tzinfo=dt.UTC)


def _iso(d: dt.datetime | None) -> str | None:
    return _aware(d).isoformat() if d else None


@dataclass
class IngestResult:
    scan_id: int
    new: list[Finding] = field(default_factory=list)
    reopened: list[Finding] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)  # fingerprints
    still_open: int = 0

    def counts(self) -> dict[str, int]:
        return {"new": len(self.new), "reopened": len(self.reopened), "fixed": len(self.fixed),
                "still_open": self.still_open}


class Store:
    def __init__(self, url: str = "sqlite:///patchwatch.db", engine: Engine | None = None) -> None:
        if engine is None and url in ("sqlite://", "sqlite:///:memory:"):
            # One shared connection, so an in-memory database is the same for every thread.
            engine = create_engine(url, poolclass=StaticPool, connect_args={"check_same_thread": False})
        self.engine = engine or create_engine(url)
        Base.metadata.create_all(self.engine)

    def session(self) -> Session:
        return Session(self.engine, expire_on_commit=False)

    def project(self, s: Session, name: str) -> Project:
        """The project's row, created if needed and locked until the transaction ends."""
        query = select(Project).where(Project.name == name).with_for_update()
        p = s.scalar(query)
        if p is None:
            try:
                with s.begin_nested():
                    s.add(Project(name=name))
            except IntegrityError:
                pass  # another upload created it first
            p = s.scalars(query).one()
        return p

    def ingest(self, project: str, commit: str, findings: list[Finding], at: dt.datetime | None = None,
               label: str = "", scanners: list[str] | None = None) -> IngestResult:
        """Records a scan and moves every finding on.

        `scanners` names the scanners that finished. A finding of any other scanner is left as it
        is: a scanner that crashed or couldn't reach the network has fixed nothing. None means all.

        Uploads for one project take turns (the project row is locked), so two CI runs that
        finish together can't both open the same finding.
        """
        at = at or dt.datetime.now(dt.UTC)
        with self.session() as s, s.begin():
            p = self.project(s, project)
            scan = Scan(project_id=p.id, commit=commit, label=label, at=at, summary={})
            s.add(scan)
            s.flush()
            result = IngestResult(scan.id)
            existing = {i.fingerprint: i for i in s.scalars(select(Issue).where(Issue.project_id == p.id))}
            seen = set()
            for f in findings:
                if f.fingerprint in seen:
                    continue
                seen.add(f.fingerprint)
                issue = existing.get(f.fingerprint)
                if issue is None:
                    issue = self._open(s, p.id, f, at, commit)
                    result.new.append(f)
                    continue
                issue.line, issue.last_seen, issue.snippet = f.line, at, f.snippet
                # A scan may know more than the last one did: a new advisory, a raised severity.
                issue.title, issue.message, issue.fix, issue.cwe = f.title, f.message, f.fix, f.cwe
                if int(f.severity) != issue.severity:
                    worse = int(f.severity) > issue.severity
                    self._change_severity(issue, f.severity, at)
                    if worse and issue.status == ACCEPTED:  # a smaller risk was accepted, not this one
                        issue.status = OPEN
                        result.reopened.append(f)
                if issue.status == FIXED:
                    issue.status, issue.fixed_at = OPEN, None
                    issue.due = at + dt.timedelta(days=SLA_DAYS[Severity(issue.severity)])
                    issue.events.append(Event(at=at, kind="reopened", note=f"Back in {commit[:7]}"))
                    result.reopened.append(f)
                elif issue.status == ACCEPTED and issue.accepted_until and _aware(issue.accepted_until) <= at:
                    issue.status = OPEN
                    issue.events.append(Event(at=at, kind="acceptance_expired", note=EXPIRED))
                    result.reopened.append(f)
                if issue.status == OPEN:
                    result.still_open += 1
            for fp, issue in existing.items():
                finished = scanners is None or issue.scanner in scanners
                if fp not in seen and finished and issue.status in (OPEN, ACCEPTED):
                    issue.status, issue.fixed_at = FIXED, at
                    issue.events.append(Event(at=at, kind="fixed", note=f"Gone in {commit[:7]}"))
                    result.fixed.append(fp)
            scan.summary = result.counts()
        return result

    @staticmethod
    def _change_severity(issue: Issue, severity: Severity, at: dt.datetime) -> None:
        was = Severity(issue.severity)
        issue.events.append(Event(at=at, kind="severity_changed", note=f"{was.label} to {severity.label}"))
        if severity > was:  # worse than it was: the clock for the new severity starts now, if that's sooner
            issue.due = min(_aware(issue.due), at + dt.timedelta(days=SLA_DAYS[severity]))
        issue.severity = int(severity)

    def _open(self, s: Session, project_id: int, f: Finding, at: dt.datetime, commit: str) -> Issue:
        issue = Issue(
            project_id=project_id, fingerprint=f.fingerprint, rule_id=f.rule_id, scanner=f.scanner,
            severity=int(f.severity), title=f.title, path=f.path, line=f.line, snippet=f.snippet,
            message=f.message, fix=f.fix, cwe=f.cwe, status=OPEN, first_seen=at, last_seen=at,
            due=at + dt.timedelta(days=SLA_DAYS[f.severity]),
        )
        issue.events.append(Event(at=at, kind="opened", note=f"Found in {commit[:7]}"))
        s.add(issue)
        return issue

    def triage(self, issue_id: int, status: str, actor: str, reason: str,
               until: dt.datetime | None = None, at: dt.datetime | None = None) -> Issue:
        """A reviewer accepts a risk (until a date) or marks a false positive. Both need a reason."""
        if status not in (ACCEPTED, FALSE_POSITIVE, OPEN):
            raise ValueError(f"can't set status to {status!r}")
        if status != OPEN and not reason.strip():
            raise ValueError("a reason is required")
        if status == ACCEPTED and until is None:
            raise ValueError("an accepted risk needs an end date")
        at = at or dt.datetime.now(dt.UTC)
        if status == ACCEPTED and until is not None and _aware(until) <= at:
            raise ValueError("the end date must be in the future")
        if status != ACCEPTED:
            until = None
        with self.session() as s, s.begin():
            issue = s.get(Issue, issue_id, with_for_update=True)
            if issue is None:
                raise KeyError(issue_id)
            if issue.status == FIXED:
                raise ValueError("this finding is already fixed")
            issue.status, issue.reason, issue.accepted_until = status, reason.strip(), until
            note = reason.strip() + (f" (until {until.date().isoformat()})" if until else "")
            issue.events.append(Event(at=at, kind=status, actor=actor, note=note))
            s.flush()
            issue.events  # noqa: B018 - load before the session closes
            return issue

    def expire_acceptances(self, now: dt.datetime | None = None) -> int:
        """Opens every finding whose accepted risk has run out, without waiting for the next scan."""
        now = now or dt.datetime.now(dt.UTC)
        with self.session() as s, s.begin():
            due = [i for i in s.scalars(select(Issue).where(Issue.status == ACCEPTED).with_for_update())
                   if i.accepted_until and _aware(i.accepted_until) <= now]
            for issue in due:
                issue.status = OPEN
                issue.events.append(Event(at=now, kind="acceptance_expired", note=EXPIRED))
            return len(due)

    def issues(self, project: str, status: str | None = None) -> list[Issue]:
        with self.session() as s:
            q = select(Issue).join(Project).where(Project.name == project)
            if status:
                q = q.where(Issue.status == status)
            items = list(s.scalars(q.order_by(Issue.severity.desc(), Issue.path, Issue.line)))
            for i in items:
                i.events  # noqa: B018
            return items

    def scans(self, project: str) -> list[Scan]:
        with self.session() as s:
            return list(s.scalars(select(Scan).join(Project, Scan.project_id == Project.id)
                                  .where(Project.name == project).order_by(Scan.id)))
