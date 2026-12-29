"""Persistence for the fleet monitor.

SQLite in WAL mode, one writer, busytimeout. Every verdict is stored beside the
raw observation it was derived from, so a later reader can re-derive the verdict
instead of trusting it -- that is items 55/66's lesson, and it is the reason
`sample` is append-only and separate from `check_run`.

THE THREE-VALUED RULE IS ENFORCED HERE, at the type level. This project has paid
for it four times (items 28, 46, 62, 72): "the answer is no" and "I could not
ask" keep collapsing into one branch, and a gate that prints PASS while
measuring nothing ships. So:

  * Status.UNKNOWN is a distinct member, and NO helper in this module folds it
    into OK or into FAIL.
  * An incident is resolved ONLY by a positive observation. Absent data must
    never close an incident -- a box that stops answering goes to `unknown`, not
    to `resolved`, or a monitor silently closes everything it can no longer see.
  * `db_summary` carries row counts, because SQLITE_BUSY returns an EMPTY result
    set and a renderer that reads "0 rows" as "0 problems" prints a clean fleet.

Python 3 stdlib only, deliberately: no pip dependencies to rot in an appliance
that is expected to run unattended for months.
"""

import contextlib
import hashlib
import json
import sqlite3
import time
from enum import Enum


class Status(str, Enum):
    """The only four answers a check may give.

    A `str` subclass so it serialises to the stored text without a conversion
    step, but still an Enum so `is Status.OK` cannot be confused with a
    truthiness test on the string "fail".
    """

    OK = "ok"
    WARN = "warn"
    FAIL = "fail"
    UNKNOWN = "unknown"

    @property
    def rag(self):
        """Dashboard colour. UNKNOWN is GREY, never green -- see the module docstring."""
        return {
            Status.OK: "green",
            Status.WARN: "amber",
            Status.FAIL: "red",
            Status.UNKNOWN: "grey",
        }[self]

    @property
    def is_bad(self):
        """True only for the two states that represent a KNOWN problem.

        UNKNOWN is deliberately excluded: it is not evidence of a problem, and
        it is not evidence of health either. Callers that want "should this
        raise/alert" must say which they mean.
        """
        return self in (Status.WARN, Status.FAIL)


SEVERITY = {Status.WARN: "amber", Status.FAIL: "red"}

# Incident lifecycle.
#
#   pending   -- confirming, but has not yet reached the confirmation threshold
#   open      -- confirmed; the condition is believed real
#   unknown   -- was open, and can no longer be observed (NOT resolved)
#   latched   -- a remedy was attempted twice and did not clear it; automatic
#                action is disabled until a human clears it
#   resolved  -- positively observed to be gone
#   dismissed -- a HUMAN closed it, with a reason, and that is a different fact
#                from `resolved`. See `dismiss()` for why they must not merge.

# THE LIVE SET, DEFINED ONCE.
#
# "Still on the board" is asked in six places -- the partial unique index, the
# three UPDATE guards, and both readers -- and until 2026-10-04 each spelled the
# list out again. That is not a style preference: adding a terminal state to
# five of the six leaves an incident invisible to whichever one was missed, and
# the failure is silent in the direction that matters. A missed *reader* hides a
# live condition; a missed *guard* lets a dismissed row keep absorbing updates;
# a missed *index* lets two live rows exist for one key, which is the divergence
# `incident_key`'s docstring already warns about from the other end. It is the
# same lesson as items 71/84 (two retypings of one rule, and the one that
# deletes was the wrong one), applied before it can bite rather than after.
#
# Order matters only for readability; membership is what is load-bearing.
LIVE_STATES = ("pending", "open", "unknown", "latched")

# Rendered once, for the SQL that cannot take a bound parameter (an index
# definition, and the guards built from this list). The values are literals
# defined three lines up, so there is nothing here to inject.
LIVE_SQL = ", ".join("'%s'" % s for s in LIVE_STATES)

# AND A SECOND LIST, WHICH IS *NOT* THE SAME ONE -- worth stating because
# `live_incidents` spelled it out unspaced and unremarked since the store was
# written. A `pending` row still OWNS its key (so it belongs in LIVE_STATES and
# in the unique index) but it is not yet an incident: it is awaiting its
# confirmation streak, and `sync_incident` DELETES it outright if the condition
# clears first. So "still live" and "on the board" are two questions with two
# answers, and the second is what the dashboard and the operator surfaces show.
# Two lists, both named, both explained -- rather than four spellings of one.
CONFIRMED_STATES = ("open", "unknown", "latched")
CONFIRMED_SQL = ", ".join("'%s'" % s for s in CONFIRMED_STATES)

# A FROZEN INCIDENT IS NOT PAINTED RED.
#
# `sync_incident`'s docstring has said "severity is capped" since the state
# machine was written, and the code did not do it: `severity` is written once at
# INSERT and never updated, so an incident that froze into `unknown` kept the
# `red` it earned while it was still gradeable. That is the board showing a
# permanent red for a condition nobody can currently see, and on 2026-10-04 it
# showed exactly that for `tvh_response_ms` -- the only red on the dashboard,
# unfixable by any action, which is item 72's alarm fatigue with a new origin.
#
# Capping is lossy on purpose. The severity column answers "how bad was this
# when we could still see it"; the STATE answers "can we see it now", and the
# two together are what a reader needs. Demoting a frozen red to amber also
# drops it below every live red in the ORDER BY that both readers use, which is
# the practical intent: an unobservable condition must not outrank an observed
# one.
SEVERITY_CAPPED = {"red": "amber", "amber": "amber"}

# A single poll never creates an incident. At a 60 s interval this is 3 minutes
# of continuous confirmation, which is deliberately longer than any single
# transient (an NFS hiccup, a container restart) and far shorter than anything
# an operator would want to hear about twice.
CONFIRM_POLLS = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Append-only raw observations. `epoch_seq` is a monotonic poll counter and is
-- what ordering and dedup windows key off; wall-clock `ts` is stored too but is
-- never the ordering authority, because a QTS NTP step makes it go backwards.
CREATE TABLE IF NOT EXISTS sample (
    id        INTEGER PRIMARY KEY,
    ts        REAL    NOT NULL,
    epoch_seq INTEGER NOT NULL,
    target    TEXT    NOT NULL,
    metric    TEXT    NOT NULL,
    value     REAL,
    unit      TEXT,
    text      TEXT
);
CREATE INDEX IF NOT EXISTS sample_lookup ON sample (target, metric, epoch_seq);

CREATE TABLE IF NOT EXISTS check_run (
    id          INTEGER PRIMARY KEY,
    ts          REAL    NOT NULL,
    epoch_seq   INTEGER NOT NULL,
    target      TEXT    NOT NULL,
    check_id    TEXT    NOT NULL,
    -- The incident key is (target, check_id, subject), so an approval's
    -- freshness test needs the subject too. It was absent from this table
    -- (only check_run's in-memory results carried it), which made the store's
    -- freshness question weaker than the one `heal.consider` asks.
    subject     TEXT    NOT NULL DEFAULT '',
    status      TEXT    NOT NULL,
    detail      TEXT,
    duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS check_run_lookup ON check_run (target, check_id, epoch_seq);

-- AND ONE ON `epoch_seq` ALONE, because `check_run_lookup` cannot serve the read
-- that happens on EVERY dashboard request: its leading column is `target`, so the
-- `epoch_seq` equality in web.py's newest-epoch query -- and the `MAX(epoch_seq)`
-- subquery inside it -- both degrade to a FULL SCAN of the whole table. Measured
-- on the live store 2026-10-07 at 807,263 rows / 425 MB: 5.8 s for that single
-- query and 10-14 s for the page build. That is long enough that the dashboard
-- answered after its own 5 s healthcheck had already given up, so a running
-- monitor reported as a dead one -- the exact confusion this platform exists to
-- prevent. With this index the same query is 0.006 s, and it stays a lookup as
-- the table grows rather than a scan that grows with it.
CREATE INDEX IF NOT EXISTS check_run_epoch ON check_run (epoch_seq);

-- Deliberately SEPARATE from check outcomes. This is what makes "no data" and
-- "no problem" distinguishable after the fact: it records that we TRIED, even
-- when the attempt yielded nothing to check.
CREATE TABLE IF NOT EXISTS collection_attempt (
    id          INTEGER PRIMARY KEY,
    attempted_at REAL   NOT NULL,
    epoch_seq   INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    ok          INTEGER NOT NULL,
    why         TEXT,
    duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS attempt_lookup ON collection_attempt (host, epoch_seq);

-- Incident dedup. The KEY NEVER CONTAINS A CHANGING VALUE -- not the message,
-- not a filename, not a free-space figure. A key with a changing value turns one
-- condition into hundreds of rows, which is the failure this table exists to
-- prevent. `first_evidence_json` is written once and never overwritten, so
-- post-mortem analysis can see what the condition looked like when it began
-- rather than only how it ended.
CREATE TABLE IF NOT EXISTS incident (
    id                  INTEGER PRIMARY KEY,
    key                 TEXT    NOT NULL,
    target              TEXT    NOT NULL,
    check_id            TEXT    NOT NULL,
    subject             TEXT    NOT NULL DEFAULT '',
    state               TEXT    NOT NULL,
    severity            TEXT,
    first_seen          REAL    NOT NULL,
    last_seen           REAL    NOT NULL,
    first_epoch_seq     INTEGER NOT NULL,
    confirm_streak      INTEGER NOT NULL DEFAULT 1,
    observed_count      INTEGER NOT NULL DEFAULT 1,
    first_evidence_json TEXT,
    last_detail         TEXT,
    resolved_at         REAL,
    remedy_attempts     INTEGER NOT NULL DEFAULT 0,
    remedy_last_at      REAL,
    remedy_latched      INTEGER NOT NULL DEFAULT 0,
    -- `dismissed_at`/`_by`/`_reason` are set ONLY by `dismiss()`. Note that a
    -- dismissal deliberately leaves `resolved_at` NULL: that column means
    -- "positively observed to be gone", and a human saying "I know about this"
    -- is not an observation. Keeping them separate is the whole point -- see
    -- `dismiss()`.
    dismissed_at        REAL,
    dismissed_by        TEXT,
    dismissed_reason    TEXT,
    UNIQUE (key, state, first_epoch_seq) ON CONFLICT IGNORE
);

-- The one canonical live row per key. Partial unique index rather than a plain
-- UNIQUE(key) so the resolved history of a key is kept forever.
--
-- IT IS INTERPOLATED FROM LIVE_STATES, AND init() RE-CREATES IT IF THE
-- DEFINITION DRIFTED, because `CREATE INDEX IF NOT EXISTS` matches on NAME and
-- will happily keep an index whose WHERE clause says something else. Adding a
-- live state would therefore leave the old index enforcing the old set, and the
-- symptom -- two live rows for one key -- is exactly what this index exists to
-- prevent. A name match is not a definition match.
CREATE UNIQUE INDEX IF NOT EXISTS incident_one_live
    ON incident (key) WHERE state IN (__LIVE_SQL__);
CREATE INDEX IF NOT EXISTS incident_state ON incident (state, last_seen);

-- The fleet's ONLY durable log. The CuBoxes run volatile 32 MB journald and
-- neither NAS keeps one, so if this table does not capture the journal, that
-- history does not exist anywhere. `cursor` detects gaps, which are themselves
-- an incident.
CREATE TABLE IF NOT EXISTS journal (
    id       INTEGER PRIMARY KEY,
    host     TEXT NOT NULL,
    cursor   TEXT,
    ts       REAL,
    unit     TEXT,
    priority INTEGER,
    message  TEXT,
    UNIQUE (host, cursor) ON CONFLICT IGNORE
);
CREATE INDEX IF NOT EXISTS journal_host ON journal (host, ts);

CREATE TABLE IF NOT EXISTS remedy (
    id                  INTEGER PRIMARY KEY,
    ts                  REAL    NOT NULL,
    key                 TEXT    NOT NULL,
    remedy              TEXT    NOT NULL,
    trigger_evidence    TEXT,
    dry_run             INTEGER NOT NULL DEFAULT 0,
    exit_status         TEXT,
    post_check_result   TEXT,
    post_check_evidence TEXT
);

CREATE TABLE IF NOT EXISTS collector_run (
    id          INTEGER PRIMARY KEY,
    ts          REAL    NOT NULL,
    epoch_seq   INTEGER NOT NULL,
    duration_ms INTEGER,
    checks_run  INTEGER,
    errors      INTEGER,
    note        TEXT
);

-- OPERATOR-COMMAND AUDIT. Commands are the only part of the platform that can
-- change the fleet, so every invocation -- including a dry run and a handler
-- that failed -- leaves a row saying who ran what, with which arguments, and
-- what came back. `output_head` is bounded (2048 chars) because a command can
-- print a lot; `output_sha` covers the FULL output, so two runs whose heads
-- agree are still distinguishable.
CREATE TABLE IF NOT EXISTS command_run (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    module      TEXT NOT NULL,
    command     TEXT NOT NULL,
    actor       TEXT NOT NULL,
    argv_json   TEXT NOT NULL,
    dry_run     INTEGER NOT NULL,
    exit_status INTEGER NOT NULL,
    output_head TEXT,
    output_sha  TEXT,
    duration_ms INTEGER NOT NULL
);

-- ONE ROW PER ADVISOR PER EPOCH, ALWAYS -- the run that raised and the run
-- that overran its budget included. A run with no row reads exactly like an
-- advisor that was never configured, so the failures are the rows that matter.
CREATE TABLE IF NOT EXISTS advisor_run (
    id                    INTEGER PRIMARY KEY,
    ts                    REAL    NOT NULL,
    advisor               TEXT    NOT NULL,
    module                TEXT    NOT NULL DEFAULT '',
    status                TEXT    NOT NULL,
    duration_ms           INTEGER NOT NULL,
    window_requested_days INTEGER NOT NULL DEFAULT 0,
    window_available_days REAL    NOT NULL DEFAULT 0.0,
    detail                TEXT
);
CREATE INDEX IF NOT EXISTS advisor_run_advisor ON advisor_run (advisor, ts);

-- ADVISOR OUTPUT IS ADDITIVE. An insight is a claim an advisor makes about the
-- fleet; a proposal asks for a change. Neither is an incident (an insight has no
-- state machine and no check can resolve it) and neither is a command (a
-- proposal cannot act until a human decides it). Keeping them out of those
-- tables is what keeps their semantics untouched.
CREATE TABLE IF NOT EXISTS insight (
    id            INTEGER PRIMARY KEY,
    ts            REAL    NOT NULL,
    advisor       TEXT    NOT NULL DEFAULT '',
    module        TEXT    NOT NULL,
    target        TEXT    NOT NULL DEFAULT '',
    check_id      TEXT    NOT NULL DEFAULT '',
    subject       TEXT    NOT NULL DEFAULT '',
    kind          TEXT    NOT NULL,
    severity      TEXT    NOT NULL DEFAULT 'info',
    confidence    REAL    NOT NULL DEFAULT 0.0,
    title         TEXT    NOT NULL,
    body          TEXT    NOT NULL,
    evidence_json TEXT,
    expires_at    REAL    NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS insight_module ON insight (module, ts);

CREATE TABLE IF NOT EXISTS proposal (
    id           INTEGER PRIMARY KEY,
    ts           REAL    NOT NULL,
    module       TEXT    NOT NULL,
    kind         TEXT    NOT NULL,
    payload_json TEXT    NOT NULL,
    rationale    TEXT    NOT NULL,
    state        TEXT    NOT NULL DEFAULT 'pending',
    expires_at   REAL    NOT NULL DEFAULT 0,
    decided_at   REAL,
    actor        TEXT,
    executed_at  REAL
);
CREATE INDEX IF NOT EXISTS proposal_module ON proposal (module, ts);
CREATE INDEX IF NOT EXISTS proposal_state ON proposal (state, expires_at);

-- A LIVE THRESHOLD BAND, WITHOUT A REBUILD. The threshold files are still the
-- baseline -- an override is an operator-approved adjustment layered on top --
-- so the store holds only the specs that differ from their file. `previous_json`
-- is the band the file declared when the override was applied, which is what
-- `--revert-threshold` restores and what makes the change auditable after the
-- file is edited again. `proposal_id` is the approval that wrote the row.
CREATE TABLE IF NOT EXISTS threshold_override (
    spec_id       TEXT PRIMARY KEY,
    module        TEXT NOT NULL,
    green         REAL NOT NULL,
    amber         REAL NOT NULL,
    actor         TEXT NOT NULL,
    applied_at    REAL NOT NULL,
    previous_json TEXT NOT NULL,
    proposal_id   INTEGER
);

-- THE SETTINGS OVERLAY, TYPED. The config files remain the defaults; a row
-- here is an operator-approved override layered on top, exactly as
-- threshold_override is for a band -- so a `reset` is a DELETE, because "no
-- row" is what makes the file's value apply again.
--
-- `value_json` keeps the value's TYPE rather than flattening it to text on the
-- way in; `setting_env` is the single place that flattens to an env string,
-- because that is the one reader that cannot take a list.
--
-- `setting_change` is append-only and separate: `setting` says what is in
-- force, `setting_change` says how it got that way. Both audit columns are
-- named `_json` and hold either JSON or the literal redaction marker -- a
-- secret's value is never written here, in either direction.
--
-- `secret` IS ON THE ROW, NOT ONLY ON THE CALL. The write that removes a value
-- (a reset) and the write that replaces it are not the write that declared it
-- secret, so a flag passed only to `put_setting` would log the old plaintext on
-- both. The row is the authority, and it travels with the value.
CREATE TABLE IF NOT EXISTS setting (
    module     TEXT NOT NULL,
    key        TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at REAL NOT NULL,
    actor      TEXT NOT NULL,
    secret     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (module, key)
);
CREATE TABLE IF NOT EXISTS setting_change (
    id       INTEGER PRIMARY KEY,
    ts       REAL NOT NULL,
    module   TEXT NOT NULL,
    key      TEXT NOT NULL,
    action   TEXT NOT NULL,
    old_json TEXT,
    new_json TEXT,
    actor    TEXT NOT NULL
);

-- INTELLIGENCE CYCLE. One row per cycle: what it was allowed to read, what it
-- actually read, how long it took, and whether the model was called. Budget
-- use is per module because that is the unit the operator grants.
CREATE TABLE IF NOT EXISTS intelligence_cycle (
    id              INTEGER PRIMARY KEY,
    ts              REAL    NOT NULL,
    status          TEXT    NOT NULL,
    duration_ms     INTEGER,
    modules_granted TEXT    NOT NULL,
    modules_read    TEXT    NOT NULL,
    model_calls     INTEGER NOT NULL DEFAULT 0,
    tokens_in       INTEGER,
    tokens_out      INTEGER,
    detail          TEXT    NOT NULL DEFAULT '',
    -- The cycle's own notes. A `partial` cycle names the modules whose view
    -- could not be built; keeping them here is what lets the page explain the
    -- status instead of only colouring it.
    notes           TEXT    NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS intelligence_cycle_ts ON intelligence_cycle (ts);

-- THE LAST SNMP WALK PER DEVICE. The Discovery sheet is a review surface; the
-- author lane needs the same candidates to propose check rows, so the result is
-- kept per device. One row per device: a newer walk replaces the older one.
CREATE TABLE IF NOT EXISTS snmp_discovery (
    device       TEXT PRIMARY KEY,
    ts           REAL NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intelligence_usage (
    cycle_id   INTEGER NOT NULL,
    module     TEXT    NOT NULL,
    rows_read  INTEGER NOT NULL DEFAULT 0,
    bytes_read INTEGER NOT NULL DEFAULT 0,
    insights   INTEGER NOT NULL DEFAULT 0,
    proposals  INTEGER NOT NULL DEFAULT 0,
    dropped    INTEGER NOT NULL DEFAULT 0,
    -- Series the view read but could not attribute to an owned spec, as JSON
    -- {metric: target}. A pack that dropped them must not read as complete.
    unattributed TEXT  NOT NULL DEFAULT '{}',
    PRIMARY KEY (cycle_id, module)
);
"""


def connect(path, read_only=False):
    """Open the store.

    timeout + busy_timeout are both set: the dashboard reads while the collector
    writes, and a `database is locked` error that surfaces as an empty result set
    is a false-GREEN, not a hiccup.
    """
    if read_only:
        # The dashboard opens read-only so a render can never write, and so a
        # long query cannot block the collector.
        conn = sqlite3.connect(
            "file:%s?mode=ro" % path, uri=True, timeout=30.0, isolation_level=None
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA synchronous=NORMAL")
    # Durability note: NORMAL in WAL can lose the last commits on a power cut.
    # Accepted deliberately -- this is derived telemetry, and the source of truth
    # (the state export, the journal on the box) is elsewhere. FULL would fsync
    # every poll on a NAS whose disk is already shared with 16 containers.
    return conn


def init(conn):
    """Create or bring forward the schema.

    THE SCHEMA IS NOT `CREATE TABLE IF NOT EXISTS` AND NOTHING ELSE. The store
    lives on the NAS and holds the fleet's only durable history, so it is never
    dropped and recreated -- which means a column added to the literal above
    arrives on a fresh database and silently does not arrive on the running one.
    Two explicit steps handle that, and both are idempotent.
    """
    conn.executescript(SCHEMA.replace("__LIVE_SQL__", LIVE_SQL))
    _migrate(conn)
    _ensure_live_index(conn)


# Columns added after the first deploy. (name, declaration) -- appended with
# ALTER TABLE, which SQLite allows for anything that is not PRIMARY KEY/UNIQUE.
_ADDED_COLUMNS = (
    ("dismissed_at", "REAL"),
    ("dismissed_by", "TEXT"),
    ("dismissed_reason", "TEXT"),
)


def _migrate(conn):
    have = {r[1] for r in conn.execute("PRAGMA table_info(incident)")}
    for name, decl in _ADDED_COLUMNS:
        if name not in have:
            conn.execute("ALTER TABLE incident ADD COLUMN %s %s" % (name, decl))
    # `check_run.subject` arrived with the approval freshness gate. An older
    # row gets the empty default: it is evidence recorded before the subject
    # was stored, and the approval gate then treats it as not fresh, which is
    # the safe direction.
    have = {r[1] for r in conn.execute("PRAGMA table_info(check_run)")}
    if "subject" not in have:
        conn.execute("ALTER TABLE check_run ADD COLUMN subject TEXT NOT NULL "
                     "DEFAULT ''")
    # `setting.secret` arrived with the review of the first cut. A row written
    # before it defaults to NOT secret, which is the only assumption available
    # -- the flag is not derivable from the value -- and it is the honest one:
    # nothing has declared that value secret.
    have = {r[1] for r in conn.execute("PRAGMA table_info(setting)")}
    if "secret" not in have:
        conn.execute("ALTER TABLE setting ADD COLUMN secret INTEGER NOT NULL "
                     "DEFAULT 0")
    # The intelligence cycle's notes and the per-module unattributed series
    # arrived with the review of the whole branch. An older database gets the
    # empty default, which reads as "the cycle wrote no notes" -- true for every
    # row recorded before the column existed.
    have = {r[1] for r in conn.execute("PRAGMA table_info(intelligence_cycle)")}
    if "notes" not in have:
        conn.execute("ALTER TABLE intelligence_cycle ADD COLUMN notes TEXT "
                     "NOT NULL DEFAULT '[]'")
    have = {r[1] for r in conn.execute("PRAGMA table_info(intelligence_usage)")}
    if "unattributed" not in have:
        conn.execute("ALTER TABLE intelligence_usage ADD COLUMN unattributed "
                     "TEXT NOT NULL DEFAULT '{}'")


def _ensure_live_index(conn):
    """Recreate `incident_one_live` if its WHERE clause no longer matches.

    `CREATE INDEX IF NOT EXISTS` matches on NAME, so an index created by an
    earlier revision keeps enforcing THAT revision's state list no matter what
    LIVE_STATES says now. The drift is invisible and its consequence is two live
    rows for one key -- the condition the index exists to forbid. So the
    definition is compared, not assumed, and a mismatch is repaired here rather
    than discovered later.

    A rebuild that FAILS is left to fail loudly: that means the table already
    holds a duplicate live row, which is a real fault and not something to paper
    over by skipping the index.
    """
    want = ("CREATE UNIQUE INDEX incident_one_live ON incident (key) "
            "WHERE state IN (%s)" % LIVE_SQL)
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name=?",
        ("incident_one_live",),
    ).fetchone()
    if row is not None and row[0] == want:
        return
    conn.execute("DROP INDEX IF EXISTS incident_one_live")
    conn.execute(want)


def next_epoch_seq(conn):
    """Monotonic poll counter. Survives restarts by being read back from meta."""
    row = conn.execute("SELECT value FROM meta WHERE key = 'epoch_seq'").fetchone()
    seq = int(row["value"]) + 1 if row else 1
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('epoch_seq', ?) "
        "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (str(seq),),
    )
    return seq


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


def record_sample(conn, seq, target, metric, value=None, unit=None, text=None):
    conn.execute(
        "INSERT INTO sample (ts, epoch_seq, target, metric, value, unit, text) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (time.time(), seq, target, metric, value, unit, text),
    )


def record_check(conn, seq, target, check_id, status, detail, duration_ms=None,
                 subject=""):
    conn.execute(
        "INSERT INTO check_run "
        "(ts, epoch_seq, target, check_id, subject, status, detail, "
        "duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            time.time(),
            seq,
            target,
            check_id,
            subject or "",
            status.value if isinstance(status, Status) else str(status),
            detail,
            duration_ms,
        ),
    )


def record_attempt(conn, seq, host, ok, why, duration_ms=None):
    conn.execute(
        "INSERT INTO collection_attempt "
        "(attempted_at, epoch_seq, host, ok, why, duration_ms) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (time.time(), seq, host, 1 if ok else 0, why, duration_ms),
    )


def record_collector_run(conn, seq, duration_ms, checks_run, errors, note=None):
    conn.execute(
        "INSERT INTO collector_run "
        "(ts, epoch_seq, duration_ms, checks_run, errors, note) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (time.time(), seq, duration_ms, checks_run, errors, note),
    )


# The head kept in the row. Long enough to see what a command said, short
# enough that an operator command cannot make the store the biggest thing on
# the NAS; the SHA-256 covers what was cut, so truncation is lossy on the text
# and not on the identity of the output.
COMMAND_OUTPUT_HEAD = 2048


def record_command_run(conn, module, command, actor, argv, dry_run,
                       exit_status, output="", duration_ms=0):
    """One audit row per dispatch. `output` is the FULL text; the head is cut."""
    output = output or ""
    conn.execute(
        "INSERT INTO command_run (ts, module, command, actor, argv_json, "
        "dry_run, exit_status, output_head, output_sha, duration_ms) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (time.time(), module, command, actor,
         json.dumps(argv, sort_keys=True, default=str),
         1 if dry_run else 0, int(exit_status), output[:COMMAND_OUTPUT_HEAD],
         hashlib.sha256(output.encode("utf-8", "replace")).hexdigest(),
         duration_ms),
    )


def list_command_runs(conn, limit=50):
    rows = conn.execute(
        "SELECT * FROM command_run ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def record_remedy(conn, key, remedy, evidence, dry_run, exit_status,
                  post_check_result=None, post_check_evidence=None):
    conn.execute(
        "INSERT INTO remedy (ts, key, remedy, trigger_evidence, dry_run, "
        "exit_status, post_check_result, post_check_evidence) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            time.time(),
            key,
            remedy,
            json.dumps(evidence) if evidence is not None else None,
            1 if dry_run else 0,
            exit_status,
            post_check_result,
            post_check_evidence,
        ),
    )


def list_remedies(conn, limit=20):
    """The newest remedy audit rows, for the operator surfaces.

    Newest first, for the same reason `list_command_runs` is: the attempt an
    operator is looking for is the one that just failed, not the first one ever
    made.
    """
    rows = conn.execute(
        "SELECT * FROM remedy ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


ADVISOR_RUN_STATUSES = ("ok", "error", "budget")


def record_advisor_run(conn, advisor, module, status, duration_ms,
                       window_requested_days, window_available_days,
                       detail=""):
    """Store one advisor run, whatever its outcome.

    An unknown status is REFUSED: a typo would otherwise be a row nobody can
    query, and the dashboard would count the run under a status that does not
    exist. `detail` carries the traceback on error and the overrun on budget.
    """
    if status not in ADVISOR_RUN_STATUSES:
        raise ValueError("invalid advisor run status %r; expected one of %s"
                         % (status, ", ".join(ADVISOR_RUN_STATUSES)))
    cur = conn.execute(
        "INSERT INTO advisor_run (ts, advisor, module, status, duration_ms, "
        "window_requested_days, window_available_days, detail) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (time.time(), advisor, module, status, int(duration_ms),
         int(window_requested_days), float(window_available_days), detail),
    )
    return cur.lastrowid


def record_intelligence_cycle(conn, status, duration_ms, granted, read,
                              model_calls=0, tokens_in=None, tokens_out=None,
                              detail="", notes=()):
    cur = conn.execute(
        "INSERT INTO intelligence_cycle (ts, status, duration_ms, "
        "modules_granted, modules_read, model_calls, tokens_in, tokens_out, "
        "detail, notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (time.time(), status, int(duration_ms), json.dumps(list(granted)),
         json.dumps(list(read)), int(model_calls), tokens_in, tokens_out,
         detail, json.dumps(list(notes or ()))))
    return cur.lastrowid


def record_snmp_discovery(conn, device, payload):
    """Keep the latest discovery result for one device (replacing the old)."""
    with _txn(conn):
        conn.execute(
            "INSERT INTO snmp_discovery (device, ts, payload_json) "
            "VALUES (?,?,?) ON CONFLICT(device) DO UPDATE SET "
            "ts = excluded.ts, payload_json = excluded.payload_json",
            (str(device), time.time(), json.dumps(payload, default=str)))


def list_snmp_discoveries(conn):
    """[{device, ts, payload}] newest first. Never contains a community."""
    rows = conn.execute(
        "SELECT device, ts, payload_json FROM snmp_discovery "
        "ORDER BY ts DESC").fetchall()
    out = []
    for device, ts, raw in rows:
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            continue
        out.append({"device": device, "ts": ts, "payload": payload})
    return out


def get_snmp_discovery(conn, device):
    rows = [r for r in list_snmp_discoveries(conn) if r["device"] == device]
    return rows[0] if rows else None


def record_intelligence_usage(conn, cycle_id, module, rows_read=0,
                              bytes_read=0, insights=0, proposals=0,
                              dropped=0, unattributed=None):
    conn.execute(
        "INSERT INTO intelligence_usage (cycle_id, module, rows_read, "
        "bytes_read, insights, proposals, dropped, unattributed) "
        "VALUES (?,?,?,?,?,?,?,?) "
        "ON CONFLICT(cycle_id, module) DO UPDATE SET "
        "rows_read=excluded.rows_read, bytes_read=excluded.bytes_read, "
        "insights=excluded.insights, proposals=excluded.proposals, "
        "dropped=excluded.dropped, unattributed=excluded.unattributed",
        (cycle_id, module, int(rows_read), int(bytes_read), int(insights),
         int(proposals), int(dropped),
         json.dumps(dict(unattributed or {}))))


def last_intelligence_cycle(conn):
    row = conn.execute(
        "SELECT * FROM intelligence_cycle ORDER BY id DESC LIMIT 1").fetchone()
    return dict(row) if row else None


def recent_intelligence_cycles(conn, n=3):
    # THE LAST N CYCLES, NEWEST FIRST, for the engine-health check: cycles[0]
    # is the latest pass.
    return [dict(r) for r in conn.execute(
        "SELECT * FROM intelligence_cycle ORDER BY id DESC LIMIT ?",
        (int(n),)).fetchall()]


def list_intelligence_usage(conn, cycle_id):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM intelligence_usage WHERE cycle_id = ? ORDER BY module",
        (cycle_id,))]


def last_advisor_run(conn, advisor):
    """The newest run row for one advisor id, or None if it never ran.

    "Never ran" is a different fact from "ran and failed", and the operator
    surface must be able to say which -- an advisor with no row is one the
    selector did not reach, and that is a configuration question.
    """
    row = conn.execute(
        "SELECT * FROM advisor_run WHERE advisor = ? ORDER BY id DESC LIMIT 1",
        (advisor,)).fetchone()
    return dict(row) if row else None


# The insight columns this store can persist, named ONCE. `advisors.Insight`'s
# fields plus `advisor`. An unknown keyword is REFUSED rather than dropped: a
# renamed or newly added Insight field would otherwise be stored as the column
# default while the caller believed it was recorded -- silent data loss in the
# one table that is meant to be durable history.
INSIGHT_FIELDS = (
    "advisor", "module", "target", "check_id", "subject", "kind",
    "severity", "confidence", "title", "body", "evidence", "expires_at",
)
INSIGHT_REQUIRED = ("module", "kind", "title", "body")


def record_insight(conn, **fields):
    """Store one advisor insight.

    `fields` are `advisors.Insight`'s own fields plus `advisor` (the advisor's
    id); everything optional defaults so a caller that uses the dataclass as-is
    needs no translation layer. `evidence` is JSON-encoded here, once, rather
    than at every call site.
    """
    unknown = sorted(set(fields) - set(INSIGHT_FIELDS))
    if unknown:
        raise TypeError("unexpected insight field(s): %s" % ", ".join(unknown))
    missing = [name for name in INSIGHT_REQUIRED if name not in fields]
    if missing:
        raise TypeError("missing required insight field(s): %s"
                        % ", ".join(missing))
    cur = conn.execute(
        "INSERT INTO insight (ts, advisor, module, target, check_id, subject, "
        "kind, severity, confidence, title, body, evidence_json, expires_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (time.time(), fields.get("advisor", ""), fields["module"],
         fields.get("target", ""), fields.get("check_id", ""),
         fields.get("subject", ""), fields["kind"],
         fields.get("severity", "info"), fields.get("confidence", 0.0),
         fields["title"], fields["body"],
         json.dumps(fields.get("evidence", {})), fields.get("expires_at", 0)),
    )
    return cur.lastrowid


def list_insights(conn, module=None, limit=100):
    """Newest first, for the operator surface."""
    sql = "SELECT * FROM insight"
    params = []
    if module:
        sql += " WHERE module = ?"
        params.append(module)
    rows = conn.execute(sql + " ORDER BY id DESC LIMIT ?",
                        tuple(params) + (limit,)).fetchall()
    return [dict(r) for r in rows]


def newest_insight(conn, advisor, kind, target="", check_id="", subject="",
                   module="", since=None):
    """The newest insight for one identity, optionally no older than `since`.

    The identity is `(advisor, kind, target, check_id, subject, module)` -- the
    same selection the runner uses to decide whether an epoch's advice is new
    or a repeat. `module` is part of it because ONE advisor now runs per
    granted module: the reference report carries no target, check id or
    subject, so without the module two modules' reports would share an identity
    and the second would overwrite the first in place. `since` is what turns
    that into a dedupe window: an advisor that runs every minute must not write
    a row every minute.
    """
    sql = ("SELECT * FROM insight WHERE advisor = ? AND kind = ? AND target = ? "
           "AND check_id = ? AND subject = ? AND module = ?")
    params = [advisor or "", kind or "", target or "", check_id or "",
              subject or "", module or ""]
    if since is not None:
        sql += " AND ts >= ?"
        params.append(since)
    row = conn.execute(sql + " ORDER BY id DESC LIMIT 1",
                       tuple(params)).fetchone()
    return dict(row) if row else None


def recent_insights(conn, kind, module=None, target=None, check_id=None,
                    subject=None, since=None, limit=50):
    """Newest insights of one kind, with whatever filters are given.

    Used by the advisory engine to answer, from the store, whether it has
    already written the recommendation this incident/action pair deserves.
    """
    sql = "SELECT * FROM insight WHERE kind = ?"
    params = [kind]
    for column, value in (("module", module), ("target", target),
                          ("check_id", check_id), ("subject", subject)):
        if value is not None:
            sql += " AND %s = ?" % column
            params.append(value)
    if since is not None:
        sql += " AND ts >= ?"
        params.append(since)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]


def update_insight(conn, insight_id, **fields):
    """Replace an insight row's content in place, keeping its id and identity.

    Same field whitelist as `record_insight` (with `evidence` JSON-encoded here,
    once). `ts` moves to now, so a deduped row reads as current advice rather
    than as a stale one that happens to still be the newest.
    """
    unknown = sorted(set(fields) - set(INSIGHT_FIELDS))
    if unknown:
        raise TypeError("unexpected insight field(s): %s" % ", ".join(unknown))
    values = {}
    for name, value in fields.items():
        values["evidence_json" if name == "evidence" else name] = (
            json.dumps(value) if name == "evidence" else value)
    if not values:
        return 0
    values["ts"] = time.time()
    cur = conn.execute(
        "UPDATE insight SET %s WHERE id = ?"
        % ", ".join("%s = ?" % name for name in values),
        tuple(values.values()) + (insight_id,))
    return cur.rowcount


def record_proposal(conn, module, kind, payload, rationale, expires_at=0):
    """A proposal starts `pending`; only `decide_proposal` moves it."""
    cur = conn.execute(
        "INSERT INTO proposal (ts, module, kind, payload_json, rationale, state, "
        "expires_at) VALUES (?,?,?,?,?,'pending',?)",
        (time.time(), module, kind, json.dumps(payload), rationale, expires_at),
    )
    return cur.lastrowid


def record_applied_change(conn, module, kind, payload, rationale, actor):
    """Record an automatically applied change as an already-executed proposal.

    NOT routed through `claim_proposal`: no human decided this, and writing
    `approved` would fabricate a decision. `executed` is the fact.
    """
    now = time.time()
    cur = conn.execute(
        "INSERT INTO proposal (ts, module, kind, payload_json, rationale, "
        "state, expires_at, decided_at, actor, executed_at) "
        "VALUES (?,?,?,?,?,'executed',?,?,?,?)",
        (now, module, kind, json.dumps(payload), rationale, now, now, actor,
         now))
    return cur.lastrowid


def get_proposal(conn, proposal_id):
    row = conn.execute("SELECT * FROM proposal WHERE id = ?",
                       (proposal_id,)).fetchone()
    return dict(row) if row else None


def proposal_expired(row, now=None):
    """A pending row past its expiry is EXPIRED, whatever the state column says.

    The collector rewrites expired rows with `expire_proposals()`, but the
    dashboard reads a store that may not have been collected since the deadline
    (that is exactly the stale-collector case), so the display cannot depend on
    that rewrite having happened.
    """
    expires_at = row.get("expires_at") if hasattr(row, "get") else row["expires_at"]
    if not expires_at:
        return False
    return float(expires_at) <= (time.time() if now is None else now)


def expire_proposals(conn, now=None):
    """Move every pending proposal past its deadline to `expired`.

    Called by the healer once per epoch and by the ctl verbs that decide one, so
    the stored state converges without a second timer. `decided_at` records when
    the deadline lapsed, not a human decision; `actor` stays NULL for that reason.
    """
    now = time.time() if now is None else now
    cur = conn.execute(
        "UPDATE proposal SET state = 'expired', decided_at = ? "
        "WHERE state = 'pending' AND expires_at > 0 AND expires_at <= ?",
        (now, now))
    return cur.rowcount


def _proposal_payload(row):
    try:
        payload = json.loads(row["payload_json"])
    except (TypeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def last_action_proposal(conn, incident_key, action_id):
    """The newest proposal for one `(incident, action)`, whatever its state.

    The healer needs the DECIDED history as well as the pending set: an
    approved proposal that executed leaves the incident open, and without this
    the next epoch would write a fresh proposal immediately -- a queue that
    cycles and later approvals that refuse on an exhausted attempt budget.
    """
    rows = conn.execute(
        "SELECT * FROM proposal WHERE kind = 'action' ORDER BY id DESC"
    ).fetchall()
    for row in rows:
        payload = _proposal_payload(row)
        if (payload.get("incident_key") == incident_key
                and payload.get("action_id") == action_id):
            return dict(row)
    return None


def list_pending_nominations(conn):
    """Pending action proposals the ladder marked for automatic execution.

    The mark lives in the payload, not in a column: `auto_execute` is written by
    the intelligence cycle only after every gate answered yes, and it is read
    back here at the NEXT epoch -- which is the whole point of deferring.
    """
    out = []
    for row in conn.execute(
            "SELECT * FROM proposal WHERE kind = 'action' AND state = 'pending' "
            "ORDER BY id").fetchall():
        payload = _proposal_payload(row)
        if payload.get("auto_execute") is True:
            out.append(dict(row))
    return out


def mark_ladder_executed(conn, proposal_id):
    """pending -> executed, actor `ladder`. Rowcount 0 means it was decided.

    NOT routed through `decide_proposal`: `executed` is not a human decision,
    and `decided_at` would claim one. The conditional UPDATE is what stops a
    second epoch from re-recording a nomination a human already rejected.
    """
    cur = conn.execute(
        "UPDATE proposal SET state = 'executed', executed_at = ?, actor = 'ladder' "
        "WHERE id = ? AND state = 'pending'", (time.time(), proposal_id))
    return cur.rowcount


def last_threshold_proposal(conn, spec_id):
    """The NEWEST `threshold_change` proposal for one spec, whatever its state.

    The producer needs the decided history, not only the pending set: a
    rejected or just-executed proposal must not regenerate on the next epoch
    (60 s later), or `--reject` is inert. Expiry is handled by the caller --
    a lapsed row is absent, not a decision.
    """
    rows = conn.execute(
        "SELECT * FROM proposal WHERE kind = 'threshold_change' "
        "ORDER BY id DESC").fetchall()
    for row in rows:
        if _proposal_payload(row).get("spec_id") == spec_id:
            return dict(row)
    return None


def list_proposals(conn, state=None, limit=100):
    sql = "SELECT * FROM proposal"
    params = []
    if state:
        sql += " WHERE state = ?"
        params.append(state)
    rows = conn.execute(sql + " ORDER BY id DESC LIMIT ?",
                        tuple(params) + (limit,)).fetchall()
    return [dict(r) for r in rows]


def list_applied_changes(conn, limit=50):
    """Executed `intelligence:auto` changes, newest first, payload included.

    The history behind a revert: each row carries the `before` it replaced, so
    the surface that offers the undo reads the same record the undo restores.
    Only auto-applied rows are here -- an executed human approval is a decision,
    and it is read from the proposal queue, not from this list.

    A row stays in this list after its revert; `reverted_at` is what tells the
    reader it has been undone, so the history does not disappear.
    """
    # Imported here, not at the top: `authorize` -> `thresholds` -> `store` is a
    # cycle, and this module must stay importable before the classifier loads.
    import authorize
    rows = conn.execute(
        "SELECT * FROM proposal WHERE state = 'executed' AND actor = ? "
        "ORDER BY COALESCE(executed_at, ts) DESC, id DESC LIMIT ?",
        (authorize.AUTO_ACTOR, limit)).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        payload = _proposal_payload(row)
        item["payload"] = payload
        item["reverted_at"] = payload.get("reverted_at")
        item["reverted_by"] = payload.get("reverted_by")
        out.append(item)
    return out


DECISION_STATES = ("approved", "rejected", "expired")


def decide_proposal(conn, proposal_id, state, actor):
    """Record the human decision. `actor` and `decided_at` are the evidence that
    this was decided rather than defaulted.

    Only a PENDING row can be decided, and the rowcount says whether anything
    happened -- 0 means the id was unknown or already decided. An unconditional
    UPDATE would let a second decision rewrite `actor`/`decided_at` on a row
    whose history is meant to be final.
    """
    if state not in DECISION_STATES:
        raise ValueError("invalid proposal state %r; expected one of %s"
                         % (state, ", ".join(DECISION_STATES)))
    cur = conn.execute(
        "UPDATE proposal SET state = ?, decided_at = ?, actor = ? "
        "WHERE id = ? AND state = 'pending'",
        (state, time.time(), actor, proposal_id),
    )
    return cur.rowcount


def claim_proposal(conn, proposal_id, actor):
    """Atomically take a PENDING proposal for execution.

    Returns the rowcount: 1 when THIS caller won the claim, 0 when the row was
    not pending. The conditional UPDATE is the whole mechanism -- two operator
    processes that both read `pending` must not both execute the action, and a
    check-then-execute sequence cannot promise that. The winner is recorded as
    the decider here (the human said yes); `mark_proposal_executed` later adds
    the execution stamp without rewriting this one.
    """
    cur = conn.execute(
        "UPDATE proposal SET state = 'approved', decided_at = ?, actor = ? "
        "WHERE id = ? AND state = 'pending'",
        (time.time(), actor, proposal_id),
    )
    return cur.rowcount


def release_proposal(conn, proposal_id):
    """Undo a claim whose execution was REFUSED, restoring `pending`.

    Only ever touches a row still in `approved`, so a proposal that executed (or
    was decided in the meantime) cannot be dragged back. A refusal is not a
    decision about the proposal: the operator can retry the approval once the
    refusal's cause is gone.
    """
    cur = conn.execute(
        "UPDATE proposal SET state = 'pending', decided_at = NULL, actor = NULL, "
        "executed_at = NULL WHERE id = ? AND state = 'approved'",
        (proposal_id,),
    )
    return cur.rowcount


def mark_proposal_executed(conn, proposal_id):
    """Record that an approved proposal ran. The decision metadata is preserved.

    Deliberately not routed through `decide_proposal`: execution is a later
    fact about the same row, and rewriting `decided_at`/`actor` would destroy
    the evidence of who approved it. STATE-GUARDED to `approved`: only a claimed
    proposal can become `executed`, so an unclaimed pending row cannot skip the
    claim. Returns the rowcount.
    """
    cur = conn.execute(
        "UPDATE proposal SET state = 'executed', executed_at = ? "
        "WHERE id = ? AND state = 'approved'",
        (time.time(), proposal_id),
    )
    return cur.rowcount


def mark_proposal_reverted(conn, proposal_id, actor):
    """Merge `reverted_at`/`reverted_by` into an executed change's payload.

    THE STATE STAYS `executed`: the platform did apply it, and that is history.
    The marker is what says the application was undone, so the row remains in
    `list_applied_changes` with its `before` for a reader (and a second revert
    refuses on the marker rather than on a value that may match by chance).
    Returns the rowcount; 0 means the row was absent, not executed, or already
    marked.
    """
    row = get_proposal(conn, proposal_id)
    if row is None or row["state"] != "executed":
        return 0
    payload = _proposal_payload(row)
    if payload.get("reverted_at"):
        return 0
    payload["reverted_at"] = time.time()
    payload["reverted_by"] = actor
    cur = conn.execute(
        "UPDATE proposal SET payload_json = ? "
        "WHERE id = ? AND state = 'executed' AND payload_json = ?",
        (json.dumps(payload), proposal_id, row["payload_json"]),
    )
    return cur.rowcount


THRESHOLD_OVERRIDE_COLUMNS = (
    "spec_id", "module", "green", "amber", "actor", "applied_at",
    "previous_json", "proposal_id",
)


def set_threshold_override(conn, spec_id, module, green, amber, actor,
                           previous, proposal_id=None):
    """Apply one live band. `previous` is the band it is replacing, as a dict.

    INSERT OR REPLACE because `spec_id` is the key: a second approved change to
    the same spec supersedes the first, and the first's `previous_json` is the
    band this one is measured against -- not the file's, which is why the bound
    check runs against the EFFECTIVE band.
    """
    conn.execute(
        "INSERT OR REPLACE INTO threshold_override "
        "(spec_id, module, green, amber, actor, applied_at, previous_json, "
        "proposal_id) VALUES (?,?,?,?,?,?,?,?)",
        (spec_id, module, green, amber, actor, time.time(),
         json.dumps(previous), proposal_id))


def get_threshold_override(conn, spec_id):
    row = conn.execute("SELECT * FROM threshold_override WHERE spec_id = ?",
                       (spec_id,)).fetchone()
    return dict(row) if row else None


def list_threshold_overrides(conn):
    rows = conn.execute(
        "SELECT * FROM threshold_override ORDER BY spec_id").fetchall()
    return [dict(r) for r in rows]


def remove_threshold_override(conn, spec_id):
    """Delete one override, returning the row it removed (None if absent)."""
    row = get_threshold_override(conn, spec_id)
    if row is None:
        return None
    conn.execute("DELETE FROM threshold_override WHERE spec_id = ?", (spec_id,))
    return row


REDACTED = "<redacted>"


def setting_rows(conn):
    """Every override, TYPED, keyed by `(module, key)`."""
    return {(r["module"], r["key"]): json.loads(r["value_json"])
            for r in conn.execute("SELECT * FROM setting").fetchall()}


def _env_string(value):
    """One typed value as the string an env reader expects.

    A bool becomes 1/0 rather than "True"/"False", which is what every shell
    and every `int(os.environ[...])` on this fleet already parses.
    """
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (list, dict)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def setting_env(conn):
    """The overrides flattened for a config reader: bare key -> string.

    The key without its module: the module is the row's namespace, not part of
    the name the file's defaults are keyed by. Two modules declaring the same
    key therefore collide here -- the config overlay is where that is a
    question, and it has the module in hand.
    """
    return {key: _env_string(value)
            for (_module, key), value in setting_rows(conn).items()}


@contextlib.contextmanager
def _txn(conn):
    """One write transaction. `with conn:` is INERT here, not equivalent.

    These connections are autocommit (`isolation_level=None`), so sqlite3 never
    opens an implicit transaction and `with conn:` commits nothing -- a setting
    and its audit row would be two independent commits, and a crash between
    them leaves an override nobody can explain. `BEGIN IMMEDIATE` takes the
    write lock up front, so two writers serialise here rather than at the first
    INSERT. Not nestable, and nothing needs it to be.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def _setting_row(conn, module, key):
    """One row as `(typed value, secret)`, or None. The write path's read.

    Separate from `setting_rows` because that is the bulk read and the flag has
    no business in its result -- but the write path MUST have it: whether an old
    value may be written to the audit log depends on the row, not on the call.
    """
    row = conn.execute("SELECT value_json, secret FROM setting "
                       "WHERE module = ? AND key = ?",
                       (module, key)).fetchone()
    return (json.loads(row["value_json"]), bool(row["secret"])) if row else None


def _log_change(conn, module, key, action, old, new, actor,
                old_secret=False, new_secret=False):
    """Append one audit row. Each side is redacted INDEPENDENTLY.

    `old_secret` is the flag the OLD ROW carried (see `_setting_row`), and the
    caller ORs in the current write's flag: a secret write must not copy a
    plaintext it is replacing into the log either, because secrecy is declared
    at the write that marks it and everything before that was stored unmarked.

    The marker is stored VERBATIM rather than JSON-encoded. `"<redacted>"` (a
    JSON string) and `<redacted>` (the marker) reading differently is the point
    -- a reader must not have to parse to tell a redaction from a value that
    happens to spell one.
    """
    conn.execute(
        "INSERT INTO setting_change (ts, module, key, action, old_json, "
        "new_json, actor) VALUES (?,?,?,?,?,?,?)",
        (time.time(), module, key, action,
         REDACTED if old_secret else json.dumps(old),
         REDACTED if new_secret else json.dumps(new), actor))


def put_setting(conn, module, key, value, actor, secret=False):
    """Write one override and its audit row, in ONE transaction.

    `secret` is stored on the row as well as applied to this write's audit
    entries, so the write that later replaces or deletes the value still knows
    it must redact. It never affects `setting`'s value: the store keeps the
    real one, and redaction is about the trail.
    """
    with _txn(conn):
        old = _setting_row(conn, module, key)
        conn.execute(
            "INSERT INTO setting (module, key, value_json, updated_at, actor, "
            "secret) VALUES (?,?,?,?,?,?) ON CONFLICT(module, key) DO UPDATE "
            "SET value_json = excluded.value_json, updated_at = "
            "excluded.updated_at, actor = excluded.actor, "
            "secret = excluded.secret",  # secretscan:ignore -- a column copy
            (module, key, json.dumps(value), time.time(), actor,
             1 if secret else 0))
        _log_change(conn, module, key, "set",
                    old[0] if old else None, value, actor,
                    old_secret=(old[1] if old else False) or secret,
                    new_secret=secret)


def delete_setting(conn, module, key, actor):
    """Remove an override, so the file's value applies again. Audited as `reset`.

    Redacts the old value when the ROW was secret -- the caller does not pass a
    flag, and must not have to: a reset is not the write that declared secrecy.
    """
    with _txn(conn):
        old = _setting_row(conn, module, key)
        conn.execute("DELETE FROM setting WHERE module = ? AND key = ?",
                     (module, key))
        _log_change(conn, module, key, "reset",
                    old[0] if old else None, None, actor,
                    old_secret=old[1] if old else False)


def setting_changes(conn, limit=50):
    """Newest audit rows first, as stored -- `old_json`/`new_json` are text.

    `limit` is CLAMPED at zero: SQLite reads `LIMIT -1` as "no limit", so a
    negative limit from a caller would hand back the entire trail.
    """
    rows = conn.execute("SELECT * FROM setting_change ORDER BY id DESC "
                        "LIMIT ?", (max(0, int(limit)),)).fetchall()
    return [dict(r) for r in rows]


def record_journal(conn, host, cursor, ts, unit, priority, message):
    """Insert one journal line. Returns True if it was new.

    INSERT OR IGNORE against UNIQUE(host, cursor): the cursor is the dedup key,
    so re-pulling an overlapping window is free and cannot duplicate.
    """
    cur = conn.execute(
        "INSERT OR IGNORE INTO journal (host, cursor, ts, unit, priority, message) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (host, cursor, ts, unit, priority, message),
    )
    return cur.rowcount > 0


# ---------------------------------------------------------------------------
# The incident state machine
# ---------------------------------------------------------------------------


def incident_key(target, check_id, subject=""):
    """The incident key -- (host, check_id, subject) -- in exactly ONE place.

    It is a function rather than an f-string repeated at each call site because
    the collector now has a SECOND reader of these keys: the escalation in
    collect.py asks "is there a live incident on this host's reachability?" before
    deciding which positive observations to emit, and a resolution is only found
    if both sides spell the key identically. Two spellings of one concatenation is
    exactly the drift that produces an incident that can never be resolved -- a
    permanent false RED, which is worse than no check (item 72).

    `subject` is normalised to "" rather than None so a caller passing no subject
    does not put the string "None" in the middle of a key.
    """
    return "%s|%s|%s" % (target, check_id, subject or "")


def has_live_incident(conn, target, check_id, subject=""):
    """True if an UNRESOLVED incident exists for this key.

    Used by the collector to decide whether a positive observation must be
    recorded. `sync_incident` resolves only on a positive observation, so an
    incident whose cause is fixed by something other than a check result -- a
    configuration correction, say -- would otherwise stay open forever.
    """
    return _live_incident(conn, incident_key(target, check_id, subject)) is not None


def _live_incident(conn, key):
    return conn.execute(
        "SELECT * FROM incident WHERE key = ? AND state IN (%s)" % LIVE_SQL,
        (key,),
    ).fetchone()


def get_live_incident(conn, key):
    """The one live row for a key, as a dict -- the healer's approval gate."""
    row = _live_incident(conn, key)
    return dict(row) if row else None


def evidence_in_newest_epoch(conn, target, check_id, subject=""):
    """True if the NEWEST epoch observed exactly this incident.

    Approving a proposal acts on an incident, and an incident row can outlive
    the observation that produced it (a frozen `unknown` row, or one selected
    by a check id that did not run this epoch). An approval must therefore
    confirm that the EVIDENCE it is acting on was produced by the latest
    collection -- for the same `(target, check_id, subject)` triple the incident
    key is built from, not merely the same check somewhere.
    """
    row = conn.execute("SELECT MAX(epoch_seq) AS s FROM check_run").fetchone()
    seq = row["s"] if row else None
    if seq is None:
        return False
    return conn.execute(
        "SELECT 1 FROM check_run WHERE epoch_seq = ? AND target = ? "
        "AND check_id = ? AND subject = ? LIMIT 1",
        (seq, target, check_id, subject or "")).fetchone() is not None


def sync_incident(conn, seq, target, check_id, subject, status, detail,
                  evidence=None):
    """Fold one check outcome into the incident table.

    The four transitions that matter, and why each is written the way it is:

      * confirming -> confirming   : update counters, EMIT NOTHING. This is the
        whole point of dedup: 20 hours at 60 s is 1,200 observations and ONE row.
      * confirming -> absent       : RESOLVE ONLY ON A POSITIVE OBSERVATION.
        `Status.OK` resolves. `Status.UNKNOWN` does NOT -- see below.
      * confirming -> unknown      : freeze. The incident neither advances nor
        resolves; severity is capped (SEVERITY_CAPPED), because "this was RED and
        we can no longer see it" is materially different from "this is RED".
      * unknown -> confirming      : UNFREEZE. Being observed bad again means it
        IS observable, so the state returns to `open` and the severity is
        restored -- a row that still says `unknown` while a check is failing in
        front of it is this table's own lie.
      * pending -> below threshold : the row is DELETED, not resolved. It never
        became an incident, so it must not appear in history as one.

    There is a fifth exit, and it is not a transition: `dismiss()`, a human
    closing a row that no check can close. It is a separate function rather than
    a status branch here because no check result can ever mean it.

    Returns the incident state string, or None if there is no incident.
    """
    key = incident_key(target, check_id, subject)
    live = _live_incident(conn, key)
    now = time.time()

    if status.is_bad:
        if live is None:
            conn.execute(
                "INSERT INTO incident (key, target, check_id, subject, state, "
                "severity, first_seen, last_seen, first_epoch_seq, "
                "confirm_streak, observed_count, first_evidence_json, last_detail) "
                "VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, 1, 1, ?, ?)",
                (
                    key, target, check_id, subject, SEVERITY[status], now, now,
                    seq, json.dumps(evidence) if evidence is not None else None,
                    detail,
                ),
            )
            return "pending"

        streak = live["confirm_streak"] + 1
        state = live["state"]
        if state == "pending" and streak >= CONFIRM_POLLS:
            state = "open"
        elif state == "unknown":
            # OBSERVED BAD AGAIN IS NOT "NO LONGER OBSERVABLE". This branch used
            # to leave `unknown` in place while the check was actively failing,
            # so a frozen incident kept the state that means "we cannot see this"
            # during epochs in which it was being seen and failing. That is a
            # false statement in the safe-looking direction, and it would have
            # defeated the severity cap below -- a capped severity is only
            # honest while the row really is unobservable.
            state = "open"
        conn.execute(
            "UPDATE incident SET state = ?, severity = ?, confirm_streak = ?, "
            "last_seen = ?, observed_count = observed_count + 1, last_detail = ? "
            "WHERE id = ?",
            (state, SEVERITY[status], streak, now, detail, live["id"]),
        )
        return state

    if status is Status.OK:
        if live is None:
            return None
        if live["state"] == "pending":
            # Never reached the threshold -- it was a transient. Remove it so it
            # cannot be read later as a condition that happened.
            conn.execute("DELETE FROM incident WHERE id = ?", (live["id"],))
            return None
        conn.execute(
            "UPDATE incident SET state = 'resolved', resolved_at = ?, "
            "last_seen = ?, last_detail = ? WHERE id = ?",
            (now, now, detail, live["id"]),
        )
        return "resolved"

    # UNKNOWN. Freeze rather than resolve: the absence of an answer is not the
    # absence of the condition. A pending row is left alone too, so a check that
    # flaps between confirming and unknown never accumulates a false streak.
    if live is None:
        return None

    capped = SEVERITY_CAPPED.get(live["severity"], live["severity"])

    if live["state"] == "open":
        conn.execute(
            "UPDATE incident SET state = 'unknown', severity = ?, last_seen = ?, "
            "last_detail = ? WHERE id = ?",
            (capped, now, detail, live["id"]),
        )
        return "unknown"

    if live["state"] == "unknown":
        # THE CAP IS A PROPERTY OF BEING FROZEN, NOT OF ARRIVING THERE. This
        # branch used to leave an already-frozen row completely alone, so a row
        # that froze before the cap existed -- which is exactly the live
        # `tvh_response_ms` row on 2026-10-04, and any row frozen by a path that
        # did not pass through the branch above -- would have gone on showing red
        # forever with the fix deployed. Re-asserting it here makes the cap
        # self-healing, and it costs nothing because the value is idempotent.
        #
        # `last_seen` IS DELIBERATELY NOT MOVED. That stamp means "when this was
        # last OBSERVED", and in this branch it was not observed -- it was
        # missed. Advancing it would make a condition frozen for a week read as
        # one seen a minute ago, which is the same lie as the uncapped severity
        # wearing a different column.
        conn.execute(
            "UPDATE incident SET state = 'unknown', severity = ?, "
            "last_detail = ? WHERE id = ?",
            (capped, detail, live["id"]),
        )
        return "unknown"

    # pending / latched are left alone -- a check that flaps between confirming
    # and unknown must never accumulate a false streak, and a latched row is
    # waiting on a human, not on this poll.
    conn.execute(
        "UPDATE incident SET last_detail = ? WHERE id = ?", (detail, live["id"])
    )
    return live["state"]


def dismiss(conn, key, reason, by):
    """A HUMAN closed this incident. Returns the new state, or None if none live.

    WHY THIS EXISTS, and it is not a convenience. `sync_incident` has exactly one
    exit from the board: a POSITIVE OBSERVATION (`Status.OK`). UNKNOWN freezes
    instead, deliberately and correctly -- the absence of an answer is not the
    answer "fine". But a check can stop being able to grade AT ALL, and then
    there is no observation that will ever close it and no fault left to fix.
    Measured 2026-10-04: `storage|tvh_response_ms|tvh-http` sat at severity red,
    state unknown, `resolved_at` NULL, 38 observations, open since 2026-09-26.
    TVH was answering in 3 ms the whole time -- with a 401, because it has
    authentication on, and the check deliberately refuses to read "any HTTP code"
    as health (a 500 would read green). So the check can now only ever return
    UNKNOWN, and the board showed a permanent red that NO action could clear.
    That is item 72 -- a permanent false alarm is how an operator learns to
    ignore red -- and it had no supported remedy at all, not even a hand edit
    through a CLI.

    DISMISSED IS NOT RESOLVED, AND THEY MUST NOT MERGE. `resolved` asserts "a
    positive observation proved this gone". A dismissal asserts only "a human
    looked and decided this should stop being shown". Those are different claims
    with different evidence, and collapsing them would let a future reader -- or
    a future check that grades recovery rates -- treat an operator's judgement
    call as a measurement. So `dismissed` is its own terminal state and
    `resolved_at` is deliberately left NULL: that column means observed-gone.

    AND IT CANNOT SILENCE A REAL FAULT. `_live_incident` no longer matches a
    dismissed row, so if the check fails again a NEW incident is opened from
    scratch and must re-earn its confirmation streak. UNKNOWN does not reopen it
    (that path returns early when there is no live row), which is what makes the
    dismissal stick for exactly the condition it was written about -- and only
    that condition.

    A REASON IS REQUIRED by the caller (see app/dismiss.py); this function does
    not default one, because a dismissal without a recorded why is an incident
    that vanishes and a future reader with no way to know it was deliberate.
    """
    row = _live_incident(conn, key)
    if row is None:
        return None
    conn.execute(
        "UPDATE incident SET state = 'dismissed', dismissed_at = ?, "
        "dismissed_by = ?, dismissed_reason = ?, last_seen = ? WHERE id = ?",
        (time.time(), by, reason, time.time(), row["id"]),
    )
    return "dismissed"


def latch_remedy(conn, key, detail=None):
    """A remedy was attempted and did not clear the condition. Stop trying."""
    conn.execute(
        "UPDATE incident SET remedy_latched = 1, state = 'latched', "
        "remedy_attempts = remedy_attempts + 1, remedy_last_at = ?, "
        "last_detail = ? WHERE key = ? AND state IN (%s)" % LIVE_SQL,
        (time.time(), detail, key),
    )


def note_remedy_attempt(conn, key, detail=None):
    conn.execute(
        "UPDATE incident SET remedy_attempts = remedy_attempts + 1, "
        "remedy_last_at = ?, last_detail = ? WHERE key = ? AND state IN (%s)"
        % LIVE_SQL,
        (time.time(), detail, key),
    )


# ---------------------------------------------------------------------------
# Reads (used by the dashboard and by the healer's preconditions)
# ---------------------------------------------------------------------------


def current_status(conn):
    """The newest outcome per (target, check_id).

    Returns a list of row-ish dicts. Callers must handle an EMPTY list as
    `unknown` unless they can prove the query covers the window -- see
    `db_summary` and the module docstring.
    """
    row = conn.execute("SELECT MAX(epoch_seq) AS s FROM check_run").fetchone()
    seq = row["s"] if row else None
    if seq is None:
        return []
    # Tie-break on id: several checks share an epoch_seq, and a re-run of the
    # same check within one poll must show the later one.
    rows = conn.execute(
        "SELECT target, check_id, status, detail, ts, MAX(id) AS id "
        "FROM check_run WHERE epoch_seq = ? GROUP BY target, check_id",
        (seq,),
    ).fetchall()
    return [dict(r) for r in rows]


def live_incidents(conn):
    """Confirmed incidents -- on the board. Excludes `pending` deliberately:
    see CONFIRMED_STATES. `dismissed` and `resolved` are terminal and history."""
    rows = conn.execute(
        "SELECT * FROM incident WHERE state IN (%s) "
        "ORDER BY severity = 'red' DESC, first_seen ASC" % CONFIRMED_SQL
    ).fetchall()
    return [dict(r) for r in rows]


def recent_incidents(conn, limit=50):
    """Terminal incidents, most recently closed first -- the board's history.

    BOTH terminal states belong here: `resolved` (a positive observation) and
    `dismissed` (a human's decision). They are not interchangeable, but each is
    a row that has left the board and a reader is entitled to see it.

    `dismiss()` deliberately leaves `resolved_at` NULL, so the sort key is
    whichever close stamp the row actually has. Ordering on `resolved_at` alone
    would silently drop every dismissed row to the bottom.
    """
    rows = conn.execute(
        "SELECT * FROM incident WHERE state IN ('resolved', 'dismissed') "
        "ORDER BY COALESCE(resolved_at, dismissed_at) DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def live_incidents_for_targets(conn, targets):
    """Confirmed incidents against any of `targets` -- the rows a layer owns.

    Deliberately CONFIRMED_STATES, like `live_incidents`: a `pending` row was
    never an incident.

    NOT AN OWNERSHIP SELECTOR. Modules share reporting targets, so freezing by
    target would claim another module's rows -- use `live_incidents_for_checks`
    with the ids the module declares.
    """
    if not targets:
        return []
    marks = ", ".join("?" for _ in targets)
    rows = conn.execute(
        "SELECT * FROM incident WHERE state IN (%s) AND target IN (%s)"
        % (CONFIRMED_SQL, marks), tuple(targets)).fetchall()
    return [dict(r) for r in rows]


def live_incidents_for_checks(conn, check_ids):
    """Confirmed incidents for any of `check_ids` -- rows a MODULE owns.

    OWNERSHIP IS BY CHECK ID, NOT BY TARGET. Two modules can share a reporting
    target (`storage`, `fleet`), so selecting rows by target would let one
    module's disablement freeze another module's incidents and stamp the wrong
    reason into them. The module declares the ids it owns (its Check classes
    plus `extra_check_ids`); this selects exactly those.
    """
    if not check_ids:
        return []
    marks = ", ".join("?" for _ in check_ids)
    rows = conn.execute(
        "SELECT * FROM incident WHERE state IN (%s) AND check_id IN (%s)"
        % (CONFIRMED_SQL, marks), tuple(check_ids)).fetchall()
    return [dict(r) for r in rows]


def freeze_incident(conn, seq, row, reason):
    """Fold an UNKNOWN observation into the row that owns it.

    A disabled module runs no checks, so no observation can ever resolve its
    incidents -- freezing is the honest state, and it is done through the same
    state machine (and so the same severity cap) as a genuinely unobservable
    check. It NEVER resolves: UNKNOWN is not the answer "fine". A `latched` row
    is left alone by that state machine -- it is waiting on a human, not on a
    poll -- and the dashboard's disabled note says so rather than implying the
    freeze covered it.
    """
    return sync_incident(conn, seq, row["target"], row["check_id"],
                         row["subject"], Status.UNKNOWN, reason, None)


def last_collection(conn):
    row = conn.execute(
        "SELECT ts, epoch_seq, duration_ms, checks_run, errors FROM collector_run "
        "ORDER BY epoch_seq DESC LIMIT 1"
    ).fetchone()
    return dict(row) if row else None


def db_summary(conn):
    """Row counts for every table a render depends on.

    Exists so the dashboard can distinguish "the query returned nothing because
    there is nothing" from "the query returned nothing because the database
    answered with an empty result set". A renderer that treats those as the same
    thing prints a clean fleet while blind.

    THE ROWID SPAN, NOT `COUNT(*)`: a count scans the table, which was 22.8 s
    per page build at 9.6 M `check_run` rows (measured 2026-12-29). The span is
    two index lookups. It is 0 exactly when the table is empty, and an upper
    bound on the count once rows have been deleted.
    """
    out = {}
    for table in ("sample", "check_run", "collection_attempt", "incident",
                  "journal", "remedy", "collector_run", "command_run",
                  "advisor_run", "insight", "proposal",
                  "threshold_override", "setting", "setting_change"):
        try:
            out[table] = conn.execute(
                "SELECT COALESCE((SELECT MAX(rowid) FROM %s) - "
                "(SELECT MIN(rowid) FROM %s) + 1, 0) AS n" % (table, table)
            ).fetchone()["n"]
        except sqlite3.Error as exc:
            # A failure here is reported, never zeroed.
            out[table] = "error: %s" % exc
    return out


# One week of samples at one per minute. A module constant rather than a
# parameter because there is one caller and it has never passed one.
KEEP_SAMPLES_EPOCHS = 10080

# Intelligence history is an operational trace, not the record: a cycle writes
# a row every epoch (including a recorded skip), so without an age bound the
# table grows forever -- and skipped cycles no longer bypass the cadence, which
# makes that one row per interval rather than per epoch.
KEEP_INTELLIGENCE_DAYS = 30


def prune(conn):
    """Bound growth without touching incident history.

    Samples are pruned by age; incidents, remedies and the journal are kept,
    because they are the record and the journal may be the only copy.
    Intelligence cycles and their usage age out with the samples' rationale:
    they answer "what did the layer do lately", not "what happened".
    """
    # USAGE BEFORE ITS CYCLE. The rows are keyed by `cycle_id` and have no
    # foreign key, so deleting the cycle first would orphan the usage rows,
    # which nothing could then find and delete.
    cutoff_ts = time.time() - KEEP_INTELLIGENCE_DAYS * 86400
    conn.execute(
        "DELETE FROM intelligence_usage WHERE cycle_id IN "
        "(SELECT id FROM intelligence_cycle WHERE ts < ?)", (cutoff_ts,))
    conn.execute("DELETE FROM intelligence_cycle WHERE ts < ?", (cutoff_ts,))

    row = conn.execute("SELECT MAX(epoch_seq) AS s FROM sample").fetchone()
    if not row or row["s"] is None:
        return 0
    # 10080 epochs at one per minute is one week of samples.
    cutoff = row["s"] - KEEP_SAMPLES_EPOCHS
    cur = conn.execute("DELETE FROM sample WHERE epoch_seq < ?", (cutoff,))
    return cur.rowcount
