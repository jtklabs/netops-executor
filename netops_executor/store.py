"""SQLite queue. No automatic replay of ambiguous device operations."""

import fcntl
import json
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

from . import __version__
from .models import QUEUES, ScheduledRequest

UPGRADE_KINDS = (
    "upgrade",
    "panos_upgrade",
    "eos_upgrade",
    "iosxe_upgrade",
    "ios_upgrade",
    "fortigate_upgrade",
    "opengear_upgrade",
)


# Jobs that only read from devices: a lost worker fails them and releases their locks.
READ_ONLY_KINDS = "'snmp_walk','cipher_scan','panos_tech_support','panos_aws_check'"

# Request fields renamed since a job was saved: earlier name -> current name.
RENAMED_FLAGS = {"cleanup_images": "clean_old_images", "remove_inactive": "clean_old_images"}

# Statuses that end a job or wait for the caller; entering one queues a webhook delivery.
WEBHOOK_STATUSES = (
    "succeeded",
    "completed_with_warnings",
    "failed",
    "cancelled",
    "expired",
    "recovery_required",
    "resolved",
    "manually_completed",
    "needs_review",
)
WEBHOOK_RETRY_SECONDS = 72 * 3600
# Statuses that finish a job; entering one queues the report to the request's notify_email.
EMAIL_STATUSES = tuple(status for status in WEBHOOK_STATUSES if status != "needs_review")
EMAIL_RETRY_SECONDS = 72 * 3600
# Statuses that can still run or resume, and so still need a job's encrypted secret.
SECRET_STATUSES = "'queued','running','needs_review'"
# The three operator actions on a held, running or stuck job, and the status each ends in.
OPERATOR_OUTCOMES = {"complete": "manually_completed", "fail": "failed", "cancel": "cancelled"}
SUCCEEDED = ("succeeded", "completed_with_warnings", "manually_completed")
# A job an operator can still act on; anything else has finished.
ACTIVE = ("queued", "running", "needs_review", "recovery_required")


def default_queue(kind):
    """Recovery and account rotation are priority; upgrades get their own pool; other work is bulk."""
    return (
        "priority"
        if kind
        in (
            "rollback",
            "password_rotation",
            "panorama_password_rotation",
            "panos_tech_support",
            "panos_aws_check",
        )
        else "upgrade"
        if kind in UPGRADE_KINDS
        else "scheduled"
    )


class Conflict(Exception):
    pass


class LostOwnership(Exception):
    pass


class CancelRequested(Exception):
    pass


class Deferred(Exception):
    pass


class NeedsReview(Exception):
    pass


class Store:
    def __init__(self, path):
        self.path = str(path)
        # Initialize one process at a time. A new database switches to WAL under an exclusive lock,
        # and SQLite fails that switch with "database is locked" instead of waiting while another
        # process creates the schema, so an API and workers starting together could crash. The lock
        # is a separate file: closing any descriptor of the database would drop SQLite's own locks.
        with open(self.path + ".init-lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.initialize()

    def initialize(self):
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY, device TEXT NOT NULL, lock_key TEXT NOT NULL,
                    kind TEXT NOT NULL, parent TEXT, request TEXT NOT NULL,
                    status TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
                    worker TEXT, heartbeat REAL, result TEXT NOT NULL DEFAULT '{}',
                    idempotency_key TEXT UNIQUE
                );
                CREATE TABLE IF NOT EXISTS locks (key TEXT PRIMARY KEY, job TEXT NOT NULL UNIQUE);
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, job TEXT NOT NULL,
                    time REAL NOT NULL, step TEXT NOT NULL, data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snmp_rows (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, job TEXT NOT NULL,
                    root_oid TEXT NOT NULL, oid TEXT NOT NULL, type TEXT NOT NULL,
                    value TEXT NOT NULL, encoding TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS snmp_rows_job ON snmp_rows(job, seq);
                CREATE TABLE IF NOT EXISTS credentials (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, priority INTEGER NOT NULL,
                    enabled INTEGER NOT NULL, revision INTEGER NOT NULL, secret BLOB NOT NULL, updated REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS job_secrets (job TEXT PRIMARY KEY, secret BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS credential_cooldowns (key TEXT PRIMARY KEY, until REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS credential_attempts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, job TEXT NOT NULL, time REAL NOT NULL, data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS resources (key TEXT PRIMARY KEY, job TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS controls (
                    job TEXT PRIMARY KEY, cancel INTEGER DEFAULT 0, waive INTEGER DEFAULT 0,
                    next_attempt REAL DEFAULT 0, continuation TEXT, operator TEXT, reason TEXT);
                CREATE TABLE IF NOT EXISTS batches (id TEXT PRIMARY KEY, request TEXT NOT NULL, key TEXT UNIQUE, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS batch_members (job TEXT PRIMARY KEY, batch TEXT NOT NULL, wave INTEGER NOT NULL, ordinal INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS gates (
                    id TEXT PRIMARY KEY, job TEXT NOT NULL, revision INTEGER NOT NULL,
                    phase TEXT NOT NULL, findings TEXT NOT NULL, state TEXT NOT NULL, decision TEXT, decision_key TEXT UNIQUE);
                CREATE TABLE IF NOT EXISTS workers (id TEXT PRIMARY KEY, heartbeat REAL, job TEXT, state TEXT);
                CREATE TABLE IF NOT EXISTS pins (
                    key TEXT PRIMARY KEY, kind TEXT NOT NULL, fingerprint TEXT NOT NULL,
                    first_seen REAL NOT NULL, last_seen REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS options (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, job TEXT NOT NULL,
                    status TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL, next_attempt REAL NOT NULL,
                    expires REAL NOT NULL, last_attempt REAL, last_error TEXT, delivered REAL);
                CREATE INDEX IF NOT EXISTS webhook_due ON webhook_deliveries(state,next_attempt,seq);
                CREATE TABLE IF NOT EXISTS email_deliveries (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
                    subject TEXT NOT NULL, status TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL, next_attempt REAL NOT NULL,
                    expires REAL NOT NULL, last_attempt REAL, last_error TEXT, delivered REAL);
                CREATE INDEX IF NOT EXISTS email_due ON email_deliveries(state,next_attempt,seq);
                CREATE INDEX IF NOT EXISTS email_subject ON email_deliveries(kind,subject,state);
                CREATE INDEX IF NOT EXISTS webhook_job ON webhook_deliveries(job,state);
                CREATE INDEX IF NOT EXISTS resources_job ON resources(job);
                CREATE INDEX IF NOT EXISTS gates_job ON gates(job);
                CREATE INDEX IF NOT EXISTS batch_members_batch ON batch_members(batch,wave);
                CREATE INDEX IF NOT EXISTS credential_attempts_job ON credential_attempts(job,seq);
                CREATE INDEX IF NOT EXISTS events_job ON events(job, seq);
                CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(status, created);
            """)

            # Serialize additive migration so concurrent API/worker starts cannot race ALTER TABLE.
            db.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(jobs)")}
            for column in ("start_at", "latest_start_at", "started_at"):
                if column not in columns:
                    db.execute(f"ALTER TABLE jobs ADD COLUMN {column} REAL")
            if "started_at" not in columns:
                # Legacy jobs have no start window. Preserve continuations as already started.
                db.execute("""UPDATE jobs SET started_at=created WHERE status!='queued' OR worker IS NOT NULL
                    OR EXISTS(SELECT 1 FROM gates WHERE gates.job=jobs.id)""")
            db.execute(
                "CREATE INDEX IF NOT EXISTS jobs_start_window ON jobs(status,started_at,latest_start_at)"
            )
            if "queue" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN queue TEXT NOT NULL DEFAULT 'scheduled'")
                db.execute(
                    "UPDATE jobs SET queue=CASE WHEN kind='rollback' THEN 'priority' "
                    f"WHEN kind IN ({','.join('?' * len(UPGRADE_KINDS))}) THEN 'upgrade' ELSE 'scheduled' END",
                    UPGRADE_KINDS,
                )
            db.execute("CREATE INDEX IF NOT EXISTS jobs_queue_order ON jobs(status,queue,created)")
            worker_columns = {row["name"] for row in db.execute("PRAGMA table_info(workers)")}
            for column in ("queues", "version"):
                if column not in worker_columns:
                    db.execute(f"ALTER TABLE workers ADD COLUMN {column} TEXT")
            # 0.32.0 named every platform's image cleanup flag clean_old_images. Saved jobs carry
            # the earlier names, and a worker validating one would refuse the unknown field.
            for row in db.execute(
                "SELECT id, request FROM jobs WHERE request LIKE '%\"cleanup_images\"%' "
                "OR request LIKE '%\"remove_inactive\"%'"
            ).fetchall():
                request = json.loads(row["request"])
                renamed = {RENAMED_FLAGS.get(key, key): value for key, value in request.items()}
                if renamed != request:
                    # Submitted jobs are saved with sorted keys, which an idempotent retry compares.
                    ordered = list(request) == sorted(request)
                    db.execute(
                        "UPDATE jobs SET request=? WHERE id=?",
                        (json.dumps(renamed, sort_keys=ordered), row["id"]),
                    )
            from .metrics import initialize_metrics

            initialize_metrics(db)
            # One alert per endpoint and presented key while it is open: repeated jobs that hit the
            # same changed key update it instead of sending another email.
            db.execute("""CREATE TABLE IF NOT EXISTS host_key_alerts (
                id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, device TEXT NOT NULL,
                presented TEXT NOT NULL, expected TEXT, mode TEXT NOT NULL, poller TEXT,
                state TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
                attempts INTEGER NOT NULL, resolved_at REAL, resolution TEXT)""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS host_key_alerts_open
                ON host_key_alerts(endpoint,presented) WHERE state='open'""")
            if "digest" not in {row["name"] for row in db.execute("PRAGMA table_info(job_secrets)")}:
                db.execute("ALTER TABLE job_secrets ADD COLUMN digest TEXT")
            # The operator's complete, fail or cancel; a batch closed by one of them.
            if "outcome" not in {row["name"] for row in db.execute("PRAGMA table_info(controls)")}:
                db.execute("ALTER TABLE controls ADD COLUMN outcome TEXT")
            if "closed" not in {row["name"] for row in db.execute("PRAGMA table_info(batches)")}:
                db.execute("ALTER TABLE batches ADD COLUMN closed TEXT")
            # A job password is needed only while the job can run or resume after a review gate.
            # Purge it on every other status change, whichever process or code path makes it,
            # keeping only the one-way digest that idempotent resubmission compares.
            db.execute("DROP TRIGGER IF EXISTS job_secrets_purge")
            db.execute(f"""CREATE TRIGGER job_secrets_purge AFTER UPDATE OF status ON jobs
                WHEN NEW.status NOT IN ({SECRET_STATUSES})
                BEGIN
                    UPDATE job_secrets SET secret=X'' WHERE job=NEW.id AND length(secret)>0;
                END""")
            db.execute(f"""UPDATE job_secrets SET secret=X'' WHERE length(secret)>0
                AND job IN (SELECT id FROM jobs WHERE status NOT IN ({SECRET_STATUSES}))""")
            # Queue a delivery in the same transaction as every status change that finishes a job,
            # whichever process or code path makes it. A delivery that was never attempted takes the
            # newer status instead of adding another; one already sent stays as it is.
            db.execute("DROP TRIGGER IF EXISTS jobs_webhook")
            db.execute(f"""CREATE TRIGGER jobs_webhook AFTER UPDATE OF status ON jobs
                WHEN NEW.status IS NOT OLD.status AND NEW.status IN ({",".join(f"'{s}'" for s in WEBHOOK_STATUSES)})
                AND EXISTS(SELECT 1 FROM options WHERE key='webhooks')
                BEGIN
                    UPDATE webhook_deliveries SET status=NEW.status
                    WHERE job=NEW.id AND state='pending' AND attempts=0;
                    INSERT INTO webhook_deliveries(id,job,status,created,next_attempt,expires)
                    SELECT lower(hex(randomblob(16))),NEW.id,NEW.status,NEW.updated,0,
                    NEW.updated+{WEBHOOK_RETRY_SECONDS}
                    WHERE NOT EXISTS(SELECT 1 FROM webhook_deliveries
                        WHERE job=NEW.id AND state='pending' AND attempts=0);
                END""")
            self.create_email_trigger(db)

    def create_email_trigger(self, db):
        """Queue a report in the same transaction as the status change that finishes a job: one
        for a job whose request has notify_email, and one check of its batch when the batch has.
        The sender decides whether the batch has finished; an unattempted check covers later ones."""
        statuses = ",".join(f"'{s}'" for s in EMAIL_STATUSES)
        db.execute("DROP TRIGGER IF EXISTS jobs_email")
        db.execute(f"""CREATE TRIGGER jobs_email AFTER UPDATE OF status ON jobs
            WHEN NEW.status IS NOT OLD.status AND NEW.status IN ({statuses})
            AND EXISTS(SELECT 1 FROM options WHERE key='email')
            BEGIN
                UPDATE email_deliveries SET status=NEW.status
                WHERE kind='job' AND subject=NEW.id AND state='pending' AND attempts=0;
                INSERT INTO email_deliveries(id,kind,subject,status,created,next_attempt,expires)
                SELECT lower(hex(randomblob(16))),'job',NEW.id,NEW.status,NEW.updated,0,
                NEW.updated+{EMAIL_RETRY_SECONDS}
                WHERE json_extract(NEW.request,'$.notify_email') IS NOT NULL
                AND NOT EXISTS(SELECT 1 FROM email_deliveries
                    WHERE kind='job' AND subject=NEW.id AND state='pending' AND attempts=0);
                INSERT INTO email_deliveries(id,kind,subject,status,created,next_attempt,expires)
                SELECT lower(hex(randomblob(16))),'batch',m.batch,'',NEW.updated,0,
                NEW.updated+{EMAIL_RETRY_SECONDS}
                FROM batch_members m JOIN batches b ON b.id=m.batch
                WHERE m.job=NEW.id AND json_extract(b.request,'$.notify_email') IS NOT NULL
                AND NOT EXISTS(SELECT 1 FROM email_deliveries
                    WHERE kind='batch' AND subject=m.batch AND state='pending' AND attempts=0);
            END""")

    def require_email(self, db, request):
        if (
            request.get("notify_email")
            and not db.execute("SELECT 1 FROM options WHERE key='email'").fetchone()
        ):
            raise Conflict(
                "notify_email needs the executor's SMTP settings (NETOPS_SMTP_HOST, NETOPS_SMTP_FROM)"
            )

    @staticmethod
    def scheduled_request(request):
        request = dict(request)
        window = ScheduledRequest.model_validate(
            {key: request.get(key) for key in ("start_at", "latest_start_at", "queue")}
        )
        for key, value in window.model_dump(include={"start_at", "latest_start_at", "queue"}).items():
            if value is None:
                request.pop(key, None)
            else:
                request[key] = value
        # Omitted unless set, so requests saved before the field existed keep matching resubmissions.
        if request.get("notify_email") is None:
            request.pop("notify_email", None)
        return (
            request,
            window.start_at.timestamp() if window.start_at is not None else None,
            window.latest_start_at.timestamp() if window.latest_start_at is not None else None,
        )

    @staticmethod
    def expire_pending(db, now):
        # Only unstarted jobs expire. Active operations and manual-review continuations keep their locks.
        rows = db.execute(
            """SELECT id,result FROM jobs WHERE status='queued' AND started_at IS NULL
            AND latest_start_at < ?""",
            (now,),
        ).fetchall()
        for row in rows:
            result = json.loads(row["result"])
            result.update(
                error_code="start_window_expired", error="latest_start_at passed before the job could start"
            )
            db.execute(
                "UPDATE jobs SET status='expired',result=?,updated=? WHERE id=?",
                (json.dumps(result), now, row["id"]),
            )
            db.execute(
                "INSERT INTO events(job,time,step,data) VALUES (?,?,?,?)",
                (row["id"], now, "start_window_expired", json.dumps({"latest_start_at_passed": True})),
            )

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def schedule_metadata(item):
        for key in ("start_at", "latest_start_at"):
            if item.get(key) is not None:
                item[key] = datetime.fromtimestamp(item[key], timezone.utc).isoformat().replace("+00:00", "Z")
        return item

    @staticmethod
    def decode(row):
        if row is None:
            raise KeyError("job not found")
        item = Store.schedule_metadata(dict(row))
        item["lock_held"] = bool(item.get("lock_held", False))
        for field in ("request", "result"):
            item[field] = json.loads(item[field])
        return item

    def get(self, job_id):
        with self.connect() as db:
            item = self.decode(
                db.execute(
                    "SELECT jobs.*, EXISTS(SELECT 1 FROM locks WHERE job=jobs.id) AS lock_held FROM jobs WHERE id=?",
                    (job_id,),
                ).fetchone()
            )
            item["credential_usage"] = [
                json.loads(r["data"]) | {"time": r["time"]}
                for r in db.execute("SELECT * FROM credential_attempts WHERE job=? ORDER BY seq", (job_id,))
            ]
            used = list(
                dict.fromkeys(
                    r["profile"] for r in item["credential_usage"] if r["outcome"] == "authenticated"
                )
            )
            item["credential_summary"] = {
                "profiles_used": used,
                "multiple_profiles_used": len(used) > 1,
                "current_profile": next(
                    (
                        r["profile"]
                        for r in reversed(item["credential_usage"])
                        if r["outcome"] == "authenticated"
                    ),
                    None,
                ),
            }
            control = db.execute("SELECT * FROM controls WHERE job=?", (job_id,)).fetchone()
            item["control"] = dict(control) if control else {}
            member = db.execute(
                "SELECT m.batch,m.wave,json_extract(b.request,'$.name') AS name FROM batch_members m "
                "JOIN batches b ON b.id=m.batch WHERE m.job=?",
                (job_id,),
            ).fetchone()
            item["batch"] = (
                {"id": member["batch"], "name": member["name"], "wave": member["wave"]} if member else None
            )
            item["validation_gates"] = [
                {
                    **dict(r),
                    "findings": json.loads(r["findings"]),
                    "decision": json.loads(r["decision"]) if r["decision"] else None,
                }
                for r in db.execute("SELECT * FROM gates WHERE job=? ORDER BY revision", (job_id,))
            ]
            return item

    def list(
        self, limit=100, offset=0, search=None, statuses=None, devices=(), exact=False, kinds=None, batch=None
    ):
        """Newest first. `search` matches part of the device, kind or job ID (any case); `devices`
        are exact device names that also match (an IP's inventory IDs, for example). With `exact`,
        only `devices` match: an IP search must not find 10.0.0.10 for 10.0.0.1. `kinds` keeps only
        those job kinds and `batch` only that batch's jobs."""
        clauses, params = [], []
        if statuses:
            clauses.append("status IN (" + ",".join("?" * len(statuses)) + ")")
            params += list(statuses)
        if kinds:
            clauses.append("kind IN (" + ",".join("?" * len(kinds)) + ")")
            params += list(kinds)
        if batch:
            clauses.append("id IN (SELECT job FROM batch_members WHERE batch=?)")
            params.append(batch)
        if exact:
            clauses.append("device IN (" + ",".join("?" * len(devices)) + ")")
            params += list(devices)
        elif search:
            like = "%" + re.sub(r"([%_\\])", r"\\\1", search.lower()) + "%"
            terms = [
                "lower(device) LIKE ? ESCAPE '\\'",
                "lower(kind) LIKE ? ESCAPE '\\'",
                "id LIKE ? ESCAPE '\\'",
            ]
            params += [like, like, like[1:]]
            if devices:
                terms.append("device IN (" + ",".join("?" * len(devices)) + ")")
                params += list(devices)
            clauses.append("(" + " OR ".join(terms) + ")")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.connect() as db:
            return [
                self.get(r["id"])
                for r in db.execute(
                    "SELECT id FROM jobs" + where + " ORDER BY created DESC LIMIT ? OFFSET ?",
                    (*params, limit, offset),
                )
            ]

    def activity(self, now=None):
        """Jobs running or holding a device, what each holds, the queued jobs it blocks, and why
        every queued job is still waiting."""
        now = time.time() if now is None else now
        with self.connect() as db:
            locks = {r["key"]: r["job"] for r in db.execute("SELECT key,job FROM locks")}
            resources = {r["key"]: r["job"] for r in db.execute("SELECT key,job FROM resources")}
            holding = set(locks.values()) | set(resources.values())
            marks = ",".join("?" * len(holding))
            rows = {
                r["id"]: dict(r)
                for r in db.execute(
                    "SELECT id,device,kind,queue,status,lock_key,parent,created,updated,started_at,start_at,"
                    "result FROM jobs WHERE status IN ('queued','running','needs_review','recovery_required')"
                    + (f" OR id IN ({marks})" if holding else ""),
                    tuple(holding),
                )
            }
            controls = {
                r["job"]: r["next_attempt"] for r in db.execute("SELECT job,next_attempt FROM controls")
            }
            gates = {
                r["job"]: r["phase"]
                for r in db.execute("SELECT job,phase FROM gates WHERE decision IS NULL ORDER BY revision")
            }
            members = {r["job"]: dict(r) for r in db.execute("SELECT job,batch,wave FROM batch_members")}
            batch_names = {
                r["id"]: r["name"]
                for r in db.execute("SELECT id,json_extract(request,'$.name') AS name FROM batches")
            }
            batch_states = {}
            for member in members.values():
                key = (member["batch"], member["wave"])
                if key not in batch_states:
                    earlier = db.execute(
                        """SELECT 1 FROM batch_members m JOIN jobs j ON j.id=m.job WHERE m.batch=? AND m.wave<?
                        AND j.status NOT IN ('succeeded','completed_with_warnings','manually_completed') LIMIT 1""",
                        key,
                    ).fetchone()
                    payload = json.loads(
                        db.execute("SELECT request FROM batches WHERE id=?", (member["batch"],)).fetchone()[0]
                    )
                    limit = next(
                        (
                            w["upgrade_at_a_time"]
                            for w in payload.get("waves", [])
                            if w["wave"] == member["wave"]
                        ),
                        None,
                    )
                    running = db.execute(
                        "SELECT count(*) FROM batch_members m JOIN jobs j ON j.id=m.job "
                        "WHERE m.batch=? AND m.wave=? AND j.status='running'",
                        key,
                    ).fetchone()[0]
                    batch_states[key] = (bool(earlier), limit is not None and running >= limit)

        def brief(row):
            result = json.loads(row["result"] or "{}")
            progress = result.get("progress") or {}
            return {
                "id": row["id"],
                "device": row["device"],
                "kind": row["kind"],
                "queue": row["queue"],
                "status": row["status"],
                "created": row["created"],
                "updated": row["updated"],
                "started_at": row["started_at"],
                "step": progress.get("step"),
                "percent": progress.get("percent"),
                "error": result.get("error"),
                "batch": (
                    {
                        "id": members[row["id"]]["batch"],
                        "name": batch_names.get(members[row["id"]]["batch"]),
                        "wave": members[row["id"]]["wave"],
                    }
                    if row["id"] in members
                    else None
                ),
            }

        def describe(row):
            words = {
                "running": "running",
                "needs_review": "waiting for a review decision",
                "recovery_required": "waiting for recovery",
            }
            return words.get(row["status"], "holding the device after it " + row["status"].replace("_", " "))

        queued = []
        for row in sorted(rows.values(), key=lambda r: (r["created"], r["id"])):
            if row["status"] != "queued":
                continue
            holder = locks.get(row["lock_key"]) or resources.get(row["lock_key"])
            if holder == row["id"]:
                holder = None
            retry = controls.get(row["id"])
            if holder is None and retry is not None:
                # Deferred after another job reserved something it needs: name that job when a
                # reservation names this job's device.
                device = row["device"] or ""
                holder = next(
                    (
                        job
                        for key, job in resources.items()
                        if job != row["id"] and key.split(":", 1)[-1] == device
                    ),
                    None,
                )
            waiting = {"blocked_by": None, "until": None}
            member = members.get(row["id"])
            if holder and row["kind"] == "rollback" and holder == row["parent"]:
                waiting.update(
                    reason="takeover", detail="Waiting to take over the lock of the job it rolls back"
                )
            elif holder and holder in rows:
                other = rows[holder]
                waiting.update(
                    reason="blocked",
                    blocked_by=holder,
                    detail=f"Blocked by {other['kind']} job {holder[:8]} on {other['device']}, which is "
                    + describe(other),
                )
            elif holder:
                waiting.update(reason="blocked", blocked_by=holder, detail=f"Blocked by job {holder[:8]}")
            elif row["start_at"] is not None and row["start_at"] > now:
                until = (
                    datetime.fromtimestamp(row["start_at"], timezone.utc).isoformat().replace("+00:00", "Z")
                )
                waiting.update(reason="scheduled", until=until, detail="Scheduled to start at " + until)
            elif member and batch_states[(member["batch"], member["wave"])][0]:
                waiting.update(
                    reason="earlier_wave", detail="Waiting for earlier waves of its batch to finish"
                )
            elif member and batch_states[(member["batch"], member["wave"])][1]:
                waiting.update(reason="wave_limit", detail="Waiting for room in its batch wave")
            elif retry is not None and retry > now:
                waiting.update(
                    reason="retrying",
                    detail="Another job holds a device or resource it needs; it retries every few seconds",
                )
            else:
                waiting.update(reason="worker", detail=f"Ready; waiting for a free {row['queue']} worker")
            queued.append({**brief(row), "waiting": waiting})

        held = []
        order = {"recovery_required": 0, "needs_review": 1, "running": 2}
        for row in sorted(rows.values(), key=lambda r: (order.get(r["status"], 0), -(r["updated"] or 0))):
            owns = sorted(
                {k for k, j in locks.items() if j == row["id"]}
                | {k for k, j in resources.items() if j == row["id"]}
            )
            if row["status"] == "queued" or (row["status"] != "running" and not owns):
                continue
            job = brief(row)
            if row["status"] == "running":
                detail = "Running" + (f": {job['step']}" if job["step"] else "")
                detail += f" ({job['percent']}%)" if job["percent"] is not None else ""
                action = None
            elif row["status"] == "needs_review":
                phase = gates.get(row["id"])
                detail = (
                    "Waiting for an operator decision"
                    + (f" on {phase.replace('_', ' ')}" if phase else "")
                    + ". The device stays locked until an operator manually completes, manually fails "
                    "or cancels the job."
                )
                action = "review"
            elif row["status"] == "recovery_required":
                detail = (
                    "Needs recovery"
                    + (f": {job['error']}" if job["error"] else "")
                    + ". The device stays locked until an operator inspects it, then manually completes, "
                    "manually fails or cancels the job."
                )
                action = "recover"
            else:
                detail = (
                    f"Finished as {row['status'].replace('_', ' ')} but still holds the device lock until it is "
                    "released by manually completing or failing it."
                )
                action = "recover"
            held.append(
                {
                    "device": row["device"],
                    "state": row["status"],
                    "job": job,
                    "holds": owns,
                    "gate": gates.get(row["id"]),
                    "detail": detail,
                    "action": action,
                    "blocking": [q for q in queued if q["waiting"]["blocked_by"] == row["id"]],
                }
            )
        summary = {
            "running": sum(h["state"] == "running" for h in held),
            "needs_review": sum(h["state"] == "needs_review" for h in held),
            "recovery_required": sum(h["state"] == "recovery_required" for h in held),
            "held": sum(h["state"] != "running" for h in held),
            "queued": len(queued),
            "blocked": sum(q["waiting"]["reason"] in ("blocked", "takeover") for q in queued),
        }
        return {"summary": summary, "held": held, "queued": queued}

    def submit(
        self,
        request,
        lock_key,
        key=None,
        kind="upgrade",
        parent=None,
        *,
        secret=None,
        secret_digest=None,
        secret_matches=None,
    ):
        """secret_matches receives the saved job_secrets row: its secret (empty once purged) and digest."""
        request, start_at, latest_start_at = self.scheduled_request(request)
        payload = json.dumps(request, sort_keys=True)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.require_email(db, request)
            self.expire_pending(db, time.time())
            if key:
                existing = db.execute(
                    "SELECT jobs.*, EXISTS(SELECT 1 FROM locks WHERE job=jobs.id) AS lock_held FROM jobs WHERE idempotency_key=?",
                    (key,),
                ).fetchone()
                if existing:
                    if (
                        existing["request"] != payload
                        or existing["kind"] != kind
                        or existing["parent"] != parent
                    ):
                        raise Conflict("idempotency key was used with different parameters")
                    saved = db.execute(
                        "SELECT secret,digest FROM job_secrets WHERE job=?", (existing["id"],)
                    ).fetchone()
                    if (saved is not None) != (secret is not None) or (
                        saved is not None and (secret_matches is None or not secret_matches(saved))
                    ):
                        raise Conflict("idempotency key was used with different parameters")
                    return self.decode(existing)
            if parent and kind == "rollback":
                source = self.decode(db.execute("SELECT * FROM jobs WHERE id=?", (parent,)).fetchone())
                if source["status"] not in (
                    "succeeded",
                    "completed_with_warnings",
                    "failed",
                    "resolved",
                    "recovery_required",
                    "manually_completed",
                ):
                    raise Conflict("finish or resolve the source job before requesting rollback")
                if "rollback" not in source["result"]:
                    raise Conflict("source job has no recorded rollback target")
            if parent and kind != "rollback":
                if not db.execute("SELECT 1 FROM jobs WHERE id=?", (parent,)).fetchone():
                    raise KeyError("parent job not found")
            now, job_id = time.time(), str(uuid.uuid4())
            db.execute(
                """INSERT INTO jobs
                (id,device,lock_key,kind,parent,request,status,created,updated,idempotency_key,start_at,latest_start_at,queue)
                VALUES (?,?,?,?,?,?,'queued',?,?,?,?,?,?)""",
                (
                    job_id,
                    # A Panorama-wide job names its Panorama target as the device.
                    request.get(
                        "device", request.get("device_ip", request.get("serial", request.get("panorama")))
                    ),
                    lock_key,
                    kind,
                    parent,
                    payload,
                    now,
                    now,
                    key,
                    start_at,
                    latest_start_at,
                    request.get("queue") or default_queue(kind),
                ),
            )
            if secret is not None:
                db.execute(
                    "INSERT INTO job_secrets(job,secret,digest) VALUES (?,?,?)",
                    (job_id, secret, secret_digest),
                )
            self.expire_pending(db, now)
        return self.get(job_id)

    def claim(self, worker, queues=QUEUES):
        """Claim the oldest eligible job, trying the worker's queues in the order given."""
        queues = tuple(queues)
        if not queues or not set(queues) <= set(QUEUES):
            raise ValueError("unknown worker queue")
        order = "".join(f" WHEN ? THEN {rank}" for rank in range(len(queues)))
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.expire_pending(db, time.time())
            for row in db.execute(
                f"""SELECT * FROM jobs WHERE status='queued' AND queue IN ({",".join("?" * len(queues))})
                ORDER BY CASE queue{order} END,created,id""",
                queues + queues,
            ).fetchall():
                now = time.time()
                if row["started_at"] is None:
                    if row["latest_start_at"] is not None and row["latest_start_at"] < now:
                        self.expire_pending(db, now)
                        continue
                    if row["start_at"] is not None and row["start_at"] > now:
                        continue
                control = db.execute("SELECT * FROM controls WHERE job=?", (row["id"],)).fetchone()
                if control and control["next_attempt"] > time.time():
                    continue
                member = db.execute("SELECT * FROM batch_members WHERE job=?", (row["id"],)).fetchone()
                if member:
                    prior = db.execute(
                        """SELECT 1 FROM batch_members m JOIN jobs j ON j.id=m.job
                        WHERE m.batch=? AND m.wave<? AND j.status NOT IN ('succeeded','completed_with_warnings','manually_completed') LIMIT 1""",
                        (member["batch"], member["wave"]),
                    ).fetchone()
                    if prior:
                        continue
                    payload = json.loads(
                        db.execute("SELECT request FROM batches WHERE id=?", (member["batch"],)).fetchone()[0]
                    )
                    maximum = next(
                        w["upgrade_at_a_time"] for w in payload["waves"] if w["wave"] == member["wave"]
                    )
                    running = db.execute(
                        "SELECT count(*) FROM batch_members m JOIN jobs j ON j.id=m.job WHERE m.batch=? AND m.wave=? AND j.status='running'",
                        (member["batch"], member["wave"]),
                    ).fetchone()[0]
                    if running >= maximum:
                        continue
                reserved = db.execute("SELECT job FROM resources WHERE key=?", (row["lock_key"],)).fetchone()
                if (
                    reserved
                    and reserved[0] != row["id"]
                    and not (row["kind"] == "rollback" and reserved[0] == row["parent"])
                ):
                    continue
                held = db.execute("SELECT job FROM locks WHERE key=?", (row["lock_key"],)).fetchone()
                takeover = row["kind"] == "rollback" and held and held[0] == row["parent"]
                if held and held[0] != row["id"] and not takeover:
                    continue
                now = time.time()
                if (
                    row["started_at"] is None
                    and row["latest_start_at"] is not None
                    and row["latest_start_at"] < now
                ):
                    self.expire_pending(db, now)
                    continue
                if takeover:
                    source = db.execute("SELECT status FROM jobs WHERE id=?", (row["parent"],)).fetchone()
                    if source[0] not in ("failed", "recovery_required", "manually_completed"):
                        continue
                    # API requires an explicit stopped-worker attestation for uncertain outcomes.
                    if source[0] in ("recovery_required", "manually_completed") and not json.loads(
                        row["request"]
                    ).get("worker_stopped"):
                        continue
                    db.execute("UPDATE resources SET job=? WHERE job=?", (row["id"], row["parent"]))
                    db.execute("DELETE FROM locks WHERE job=?", (row["parent"],))
                    db.execute(
                        "UPDATE jobs SET result=? WHERE id=?",
                        (json.dumps({"inherited_lock": True}), row["id"]),
                    )
                db.execute("INSERT OR REPLACE INTO locks VALUES (?,?)", (row["lock_key"], row["id"]))
                db.execute(
                    "UPDATE jobs SET status='running',worker=?,heartbeat=?,updated=?,started_at=coalesce(started_at,?) WHERE id=?",
                    (worker, now, now, now, row["id"]),
                )
                chosen = row["id"]
                break
            else:
                return None
        return self.get(chosen)

    def reserve(self, job, worker, keys):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._owned(db, job, worker)
            for key in sorted(set(keys)):
                legacy = db.execute("SELECT job FROM locks WHERE key=?", (key,)).fetchone()
                if legacy and legacy[0] != job:
                    return False
                owner = db.execute("SELECT job FROM resources WHERE key=?", (key,)).fetchone()
                if owner and owner[0] != job:
                    return False
            db.executemany("INSERT OR IGNORE INTO resources VALUES (?,?)", [(key, job) for key in set(keys)])
        return True

    @staticmethod
    def _owned(db, job, worker):
        row = db.execute("SELECT * FROM jobs WHERE id=?", (job,)).fetchone()
        if not row or row["status"] != "running" or row["worker"] != worker:
            raise LostOwnership("job ownership revoked")
        return row

    def checkpoint(self, job, worker):
        self.guard(job, worker)
        with self.connect() as db:
            control = db.execute("SELECT cancel FROM controls WHERE job=?", (job,)).fetchone()
            if control and control[0]:
                raise CancelRequested("cancellation requested")

    def defer(self, job, worker):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._owned(db, job, worker)
            db.execute(
                "INSERT INTO controls(job,next_attempt) VALUES (?,?) ON CONFLICT(job) DO UPDATE SET next_attempt=excluded.next_attempt",
                (job, time.time() + 3 + (int(uuid.UUID(job)) % 3000) / 1000),
            )
            # A reservation-only attempt has not begun work. Keep the original start on review continuations.
            db.execute(
                """UPDATE jobs SET status='queued',worker=NULL,heartbeat=NULL,
                started_at=CASE WHEN EXISTS(SELECT 1 FROM controls WHERE job=? AND continuation IS NOT NULL)
                THEN started_at ELSE NULL END WHERE id=?""",
                (job, job),
            )
            db.execute("DELETE FROM locks WHERE job=?", (job,))
            db.execute("DELETE FROM resources WHERE job=?", (job,))
        raise Deferred()

    def guard(self, job, worker):
        with self.connect() as db:
            row = db.execute("SELECT status,worker FROM jobs WHERE id=?", (job,)).fetchone()
            if not row or row["status"] != "running" or row["worker"] != worker:
                raise LostOwnership("job ownership was revoked; device requires inspection")

    def heartbeat(self, job, worker):
        with self.connect() as db:
            return (
                db.execute(
                    "UPDATE jobs SET heartbeat=? WHERE id=? AND worker=? AND status='running'",
                    (time.time(), job, worker),
                ).rowcount
                == 1
            )

    def reap(self, seconds):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.expire_pending(db, time.time())
            stale = db.execute(
                f"SELECT id,kind,result FROM jobs WHERE kind IN ({READ_ONLY_KINDS}) AND status='running' AND heartbeat<?",
                (time.time() - seconds,),
            ).fetchall()
            for row in stale:
                result = json.loads(row["result"])
                result["error"] = "SNMP worker heartbeat expired; partial results retained"
                if row["kind"] == "cipher_scan":
                    result.update(error_code="worker_lost", error="cipher scan worker heartbeat expired")
                if row["kind"] == "panos_tech_support":
                    # Reading a file changed nothing: fail and release the firewall for other jobs.
                    result.update(error_code="worker_lost", error="worker lost while collecting tech support")
                if row["kind"] == "panos_aws_check":
                    result.update(error_code="worker_lost", error="worker lost during the AWS drain check")
                for item in result.get("oids", []):
                    if item["status"] in ("pending", "running"):
                        item.update(status="failed", error="worker heartbeat expired")
                db.execute(
                    "UPDATE jobs SET status='failed',result=?,updated=? WHERE id=?",
                    (json.dumps(result), time.time(), row["id"]),
                )
                db.execute("DELETE FROM locks WHERE job=?", (row["id"],))
                db.execute("DELETE FROM resources WHERE job=?", (row["id"],))
            # Locks deliberately survive stale SSH workers: do not run a second job on an ambiguous device.
            db.execute(
                f"""UPDATE jobs SET status='recovery_required',updated=?
                WHERE status='running' AND kind NOT IN ({READ_ONLY_KINDS}) AND heartbeat<?""",
                (time.time(), time.time() - seconds),
            )

    def record(self, job, worker, step, data=None, result=None):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM jobs WHERE id=?", (job,)).fetchone()
            if row["status"] != "running" or row["worker"] != worker:
                raise LostOwnership("job is no longer owned")
            db.execute(
                "INSERT INTO events(job,time,step,data) VALUES (?,?,?,?)",
                (job, time.time(), step, json.dumps(data or {})),
            )
            if result is not None:
                db.execute(
                    "UPDATE jobs SET result=?,updated=? WHERE id=?", (json.dumps(result), time.time(), job)
                )

    def finish(self, job, worker, status, retain_lock=False):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            control = db.execute(
                "SELECT cancel,waive,outcome,operator,reason FROM controls WHERE job=?", (job,)
            ).fetchone()
            outcome = control["outcome"] if control else None
            final_status = status
            if outcome:
                if status in ("succeeded", "completed_with_warnings"):
                    # Finished before it reached a safe point to stop; a cancel keeps the result.
                    final_status = {"complete": "manually_completed", "fail": "failed"}.get(outcome, status)
                elif control["cancel"] and not (outcome == "cancel" and status == "recovery_required"):
                    # Stopped at the operator's request: their outcome. A cancel that left the
                    # device mid-change stays recovery_required, held until completed or failed.
                    final_status = OPERATOR_OUTCOMES[outcome]
            elif control and control["waive"]:
                final_status = "manually_completed"  # mark-done requested before 0.40.0
            changed = db.execute(
                "UPDATE jobs SET status=?,updated=? WHERE id=? AND worker=? AND status='running'",
                (final_status, time.time(), job, worker),
            ).rowcount
            operator_ended = bool(outcome) and final_status != status
            if changed and outcome and (operator_ended or control["cancel"]):
                row = db.execute("SELECT result FROM jobs WHERE id=?", (job,)).fetchone()
                result = json.loads(row["result"])
                result.setdefault("operator_action", {"action": outcome, "operator": control["operator"]})
                result["operator_action"].setdefault("reason", control["reason"])
                db.execute("UPDATE jobs SET result=? WHERE id=?", (json.dumps(result), job))
            if changed and (
                operator_ended or (status not in ("recovery_required", "needs_review") and not retain_lock)
            ):
                db.execute("DELETE FROM locks WHERE job=?", (job,))
                db.execute("DELETE FROM resources WHERE job=?", (job,))

    def events(self, job, after=0, limit=500):
        self.get(job)
        with self.connect() as db:
            return [
                {**dict(r), "data": json.loads(r["data"])}
                for r in db.execute(
                    "SELECT * FROM events WHERE job=? AND seq>? ORDER BY seq LIMIT ?", (job, after, limit)
                )
            ]

    def act(self, job, action, operator=None, reason=None):
        """Manually complete, manually fail or cancel one job: the only operator actions."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._act(db, job, action, operator, reason)
        return self.get(job)

    def _act(self, db, job, action, operator, reason):
        row = db.execute("SELECT status,result FROM jobs WHERE id=?", (job,)).fetchone()
        if not row:
            raise KeyError(job)
        status = row["status"]
        if status in SUCCEEDED:
            raise Conflict("job already completed")
        if action == "cancel" and status not in ACTIVE:
            raise Conflict("job is not cancellable")
        if action == "fail" and status == "failed":
            # Already failed: only let go of anything it still holds.
            db.execute("DELETE FROM locks WHERE job=?", (job,))
            db.execute("DELETE FROM resources WHERE job=?", (job,))
            return
        requested = db.execute("SELECT outcome FROM controls WHERE job=?", (job,)).fetchone()
        if requested and requested["outcome"] == action and status in ("queued", "running"):
            # Already under way, such as a completed job resuming to finish its steps.
            return
        record = {
            "action": action,
            "operator": operator,
            "reason": reason,
            "status_before": status,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        resume = status == "needs_review" and action == "complete"
        db.execute(
            "INSERT INTO controls(job,cancel,outcome,operator,reason) VALUES (?,?,?,?,?) "
            "ON CONFLICT(job) DO UPDATE SET cancel=excluded.cancel,outcome=excluded.outcome,"
            "operator=excluded.operator,reason=excluded.reason",
            (job, 0 if resume else 1, action, operator, reason),
        )
        db.execute(
            "INSERT INTO events(job,time,step,data) VALUES (?,?,?,?)",
            (job, time.time(), "operator_action", json.dumps(record)),
        )
        if status == "running":
            # The worker stops at its next safe point and finish() applies the outcome.
            return
        result = {**json.loads(row["result"]), "operator_action": record}
        gate = db.execute(
            "SELECT * FROM gates WHERE job=? AND state='open' ORDER BY revision DESC LIMIT 1", (job,)
        ).fetchone()
        if resume and gate:
            # Accept the findings and let the job finish its remaining steps; any later gate is
            # accepted the same way (open_gate).
            self._accept(db, gate, operator, reason)
            db.execute(
                "UPDATE jobs SET status='queued',worker=NULL,heartbeat=NULL,result=?,updated=? WHERE id=?",
                (json.dumps(result), time.time(), job),
            )
            return
        db.execute("UPDATE gates SET state='closed' WHERE job=? AND state IN ('open','pending')", (job,))
        db.execute(
            "UPDATE jobs SET status=?,result=?,updated=? WHERE id=?",
            (OPERATOR_OUTCOMES[action], json.dumps(result), time.time(), job),
        )
        db.execute("DELETE FROM locks WHERE job=?", (job,))
        db.execute("DELETE FROM resources WHERE job=?", (job,))

    @staticmethod
    def _accept(db, gate, operator, reason, automatic=False):
        decision = {
            "action": "accept",
            "gate_id": gate["id"],
            "validation_revision": gate["revision"],
            "operator": operator,
            "reason": reason,
        }
        if automatic:
            decision["automatic"] = True
        db.execute(
            "UPDATE gates SET state='pending',decision=? WHERE id=?", (json.dumps(decision), gate["id"])
        )

    def append_snmp_rows(self, job, worker, rows, result):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            owned = db.execute(
                "SELECT 1 FROM jobs WHERE id=? AND worker=? AND status='running' AND kind='snmp_walk'",
                (job, worker),
            ).fetchone()
            if not owned:
                raise LostOwnership("job is no longer owned")
            db.executemany(
                "INSERT INTO snmp_rows(job,root_oid,oid,type,value,encoding) VALUES (?,?,?,?,?,?)",
                [(job, r["root_oid"], r["oid"], r["type"], r["value"], r["encoding"]) for r in rows],
            )
            db.execute(
                "UPDATE jobs SET result=?,updated=? WHERE id=?", (json.dumps(result), time.time(), job)
            )

    def snmp_results(self, job, after=0, limit=500):
        # Read status and rows from one snapshot: terminal=true must include all committed rows.
        with self.connect() as db:
            db.execute("BEGIN")
            state = db.execute("SELECT kind,status FROM jobs WHERE id=?", (job,)).fetchone()
            if state is None or state["kind"] != "snmp_walk":
                raise KeyError("SNMP job not found")
            rows = [
                dict(r)
                for r in db.execute(
                    "SELECT seq,root_oid,oid,type,value,encoding FROM snmp_rows WHERE job=? AND seq>? ORDER BY seq LIMIT ?",
                    (job, after, limit + 1),
                )
            ]
            more = len(rows) > limit
            rows = rows[:limit]
            return {
                "id": job,
                "status": state["status"],
                "finished": state["status"] not in ("queued", "running"),
                "rows": rows,
                "next_cursor": rows[-1]["seq"] if rows else after,
                "has_more": more,
            }

    def credential_event(self, job, worker, data):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._owned(db, job, worker)
            db.execute(
                "INSERT INTO credential_attempts(job,time,data) VALUES (?,?,?)",
                (job, time.time(), json.dumps(data)),
            )

    def create_batch(
        self, batch, key, lock_key, kind="upgrade", *, secret=None, secret_digest=None, secret_matches=None
    ):
        """With a secret, every member job gets its own encrypted copy (purged as that job finishes)."""
        payload = batch.model_dump_json(
            exclude={
                key
                for key in ("start_at", "latest_start_at", "queue", "notify_email")
                if getattr(batch, key) is None
            }
        )
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.require_email(db, json.loads(payload))
            self.expire_pending(db, time.time())
            if key:
                old = db.execute("SELECT * FROM batches WHERE key=?", (key,)).fetchone()
                if old:
                    if old["request"] != payload:
                        raise Conflict("batch idempotency key has different parameters")
                    batch_id = old["id"]
                    saved = db.execute(
                        "SELECT s.secret,s.digest FROM job_secrets s JOIN batch_members m ON m.job=s.job "
                        "WHERE m.batch=? LIMIT 1",
                        (batch_id,),
                    ).fetchone()
                    if (saved is not None) != (secret is not None) or (
                        saved is not None and (secret_matches is None or not secret_matches(saved))
                    ):
                        raise Conflict("batch idempotency key has different parameters")
                    return self._batch(db, batch_id)
            batch_id, now = str(uuid.uuid4()), time.time()
            db.execute(
                "INSERT INTO batches(id,request,key,created) VALUES (?,?,?,?)", (batch_id, payload, key, now)
            )
            ordinal = 0
            for wave in batch.waves:
                for member in wave.members:
                    request, start_at, latest_start_at = self.scheduled_request(
                        batch.request_for(member).model_dump(mode="json")
                    )
                    self.require_email(db, request)
                    job = str(uuid.uuid4())
                    db.execute(
                        "INSERT INTO jobs(id,device,lock_key,kind,request,status,created,updated,start_at,latest_start_at,queue) VALUES (?,?,?,?,?,'queued',?,?,?,?,?)",
                        (
                            job,
                            member,
                            lock_key(member),
                            kind,
                            json.dumps(request),
                            now + ordinal * 0.000001,
                            now,
                            start_at,
                            latest_start_at,
                            request.get("queue") or batch.queue or default_queue(kind),
                        ),
                    )
                    db.execute(
                        "INSERT INTO batch_members VALUES (?,?,?,?)", (job, batch_id, wave.wave, ordinal)
                    )
                    if secret is not None:
                        db.execute(
                            "INSERT INTO job_secrets(job,secret,digest) VALUES (?,?,?)",
                            (job, secret, secret_digest),
                        )
                    ordinal += 1
            self.expire_pending(db, now)
            return self._batch(db, batch_id)

    def _batch(self, db, batch):
        row = db.execute("SELECT * FROM batches WHERE id=?", (batch,)).fetchone()
        if not row:
            raise KeyError(batch)
        jobs = [
            dict(r)
            for r in db.execute(
                "SELECT j.id,j.device,j.kind,j.queue,j.status,j.result,j.start_at,j.latest_start_at,j.started_at,m.wave,m.ordinal FROM jobs j JOIN batch_members m ON m.job=j.id WHERE m.batch=? ORDER BY m.ordinal",
                (batch,),
            )
        ]
        for job in jobs:
            self.schedule_metadata(job)
            job["result"] = json.loads(job["result"])
        done = all(
            j["status"] in ("succeeded", "completed_with_warnings", "manually_completed") for j in jobs
        )
        waves = []
        for wave in json.loads(row["request"])["waves"]:
            members = [j for j in jobs if j["wave"] == wave["wave"]]
            completed = sum(
                j["status"] in ("succeeded", "completed_with_warnings", "manually_completed") for j in members
            )
            waves.append(
                {
                    "wave": wave["wave"],
                    "upgrade_at_a_time": wave["upgrade_at_a_time"],
                    "total": len(members),
                    "completed": completed,
                    "running": sum(j["status"] == "running" for j in members),
                }
            )
        closed = json.loads(row["closed"]) if row["closed"] else None
        if closed:
            # Jobs it resumed to finish their remaining steps may still be running.
            busy = any(j["status"] in ("queued", "running") for j in jobs)
            status = "closing" if busy else OPERATOR_OUTCOMES[closed["action"]]
        elif done:
            status = "completed"
        elif any(
            j["status"] in ("needs_review", "failed", "recovery_required", "cancelled", "resolved", "expired")
            for j in jobs
        ):
            status = "needs_attention"
        else:
            status = "in_progress"
        return {
            "waves": waves,
            "id": batch,
            "closed": closed,
            "kind": jobs[0]["kind"] if jobs else "upgrade",
            "name": json.loads(row["request"])["name"],
            "notify_email": json.loads(row["request"]).get("notify_email"),
            "start_at": json.loads(row["request"]).get("start_at"),
            "latest_start_at": json.loads(row["request"]).get("latest_start_at"),
            "status": status,
            "device_count": len(jobs),
            "jobs": jobs,
            "status_url": "/api/v1/upgrade-batches/" + batch,
            "created": row["created"],
        }

    def batch_action(self, batch, action, operator=None, reason=None):
        """Complete, fail or cancel a whole batch: every held, running or stuck job gets the action,
        jobs that have not started are cancelled, and the batch closes with that outcome."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT closed FROM batches WHERE id=?", (batch,)).fetchone()
            if not row:
                raise KeyError(batch)
            if row["closed"]:
                previous = json.loads(row["closed"])["action"]
                if previous != action:
                    raise Conflict(f"batch was already closed with {previous}")
            else:
                members = db.execute(
                    "SELECT j.id,j.status,j.started_at FROM jobs j JOIN batch_members m ON m.job=j.id "
                    "WHERE m.batch=? ORDER BY m.ordinal",
                    (batch,),
                ).fetchall()
                for member in members:
                    if member["status"] not in ACTIVE:
                        continue
                    started = member["status"] != "queued" or member["started_at"] is not None
                    self._act(db, member["id"], action if started else "cancel", operator, reason)
                closed = {
                    "action": action,
                    "operator": operator,
                    "reason": reason,
                    "at": datetime.now(timezone.utc).isoformat(),
                }
                db.execute("UPDATE batches SET closed=? WHERE id=?", (json.dumps(closed), batch))
        return self.batch(batch)

    def batch(self, batch):
        with self.connect() as db:
            return self._batch(db, batch)

    def open_gate(self, job, worker, phase, findings, result):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._owned(db, job, worker)
            revision = db.execute(
                "SELECT coalesce(max(revision),0)+1 FROM gates WHERE job=?", (job,)
            ).fetchone()[0]
            gate = str(uuid.uuid4())
            db.execute(
                "INSERT INTO gates(id,job,revision,phase,findings,state) VALUES (?,?,?,?,?,'open')",
                (gate, job, revision, phase, json.dumps(findings)),
            )
            db.execute(
                "INSERT INTO controls(job,continuation) VALUES (?,?) ON CONFLICT(job) DO UPDATE SET continuation=excluded.continuation",
                (job, phase),
            )
            control = db.execute(
                "SELECT outcome,operator,reason FROM controls WHERE job=?", (job,)
            ).fetchone()
            if control and control["outcome"] == "complete":
                # Manually completed at an earlier gate: accept this one too and keep going.
                self._accept(
                    db,
                    {"id": gate, "revision": revision},
                    control["operator"],
                    control["reason"],
                    automatic=True,
                )
                db.execute(
                    "UPDATE jobs SET status='queued',worker=NULL,heartbeat=NULL,result=?,updated=? WHERE id=?",
                    (json.dumps(result), time.time(), job),
                )
                db.execute(
                    "INSERT INTO events(job,time,step,data) VALUES (?,?,?,?)",
                    (
                        job,
                        time.time(),
                        "validation_gate_accepted",
                        json.dumps({"phase": phase, "automatic": True}),
                    ),
                )
            else:
                db.execute(
                    "UPDATE jobs SET status='needs_review',result=?,updated=? WHERE id=?",
                    (json.dumps(result), time.time(), job),
                )
        raise NeedsReview()

    def apply_decision(self, job, worker):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._owned(db, job, worker)
            gate = db.execute(
                "SELECT * FROM gates WHERE job=? AND state='pending' ORDER BY revision DESC LIMIT 1", (job,)
            ).fetchone()
            if not gate:
                return None
            db.execute("UPDATE gates SET state='applied' WHERE id=?", (gate["id"],))
            return {**dict(gate), "decision": json.loads(gate["decision"])}

    def validated_peer(self, current, cluster, active, peer_name):
        with self.connect() as db:
            rows = db.execute(
                "SELECT status,result FROM jobs WHERE kind='upgrade' AND id!=? AND status IN ('succeeded','completed_with_warnings','manually_completed') AND NOT EXISTS(SELECT 1 FROM locks WHERE job=jobs.id) ORDER BY updated DESC",
                (current,),
            ).fetchall()
            for row in rows:
                result = json.loads(row["result"])
                if (
                    result.get("ha", {}).get("cluster") == cluster
                    and result.get("ha", {}).get("self") == peer_name
                ):
                    # Manual completion advances a wave; it does not prove the peer passed validation.
                    if row["status"] == "manually_completed" and not result.get("validation_accepted"):
                        continue
                    verified = result.get("boot_verified", {})
                    if not verified:
                        continue
                    return all(verified.get(k) == active.get(k) for k in ("volume", "version", "build"))
        return False

    def pin(self, key, kind, fingerprint):
        """Trust on first use: record a first fingerprint, then accept only a match.

        Returns "new" when this call pinned the key, "match" for the pinned key, else False."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT fingerprint FROM pins WHERE key=?", (key,)).fetchone()
            now = time.time()
            if row is None:
                db.execute("INSERT INTO pins VALUES (?,?,?,?,?)", (key, kind, fingerprint, now, now))
                return "new"
            if row["fingerprint"] != fingerprint:
                return False
            db.execute("UPDATE pins SET last_seen=? WHERE key=?", (now, key))
            return "match"

    def pinned(self, key):
        with self.connect() as db:
            row = db.execute("SELECT fingerprint FROM pins WHERE key=?", (key,)).fetchone()
        return row["fingerprint"] if row else None

    def host_key_alert(self, endpoint, device, presented, expected, mode, poller, notify):
        """Record a changed host key; queue one email only when the alert is new."""
        now = time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT id FROM host_key_alerts WHERE endpoint=? AND presented=? AND state='open'",
                (endpoint, presented),
            ).fetchone()
            if row:
                db.execute(
                    "UPDATE host_key_alerts SET last_seen=?,attempts=attempts+1 WHERE id=?", (now, row["id"])
                )
                return row["id"], False
            alert = str(uuid.uuid4())
            db.execute(
                "INSERT INTO host_key_alerts VALUES (?,?,?,?,?,?,?,'open',?,?,1,NULL,NULL)",
                (alert, endpoint, device, presented, expected, mode, poller, now, now),
            )
            if notify:
                db.execute(
                    """INSERT INTO email_deliveries(id,kind,subject,status,created,next_attempt,expires)
                    VALUES (lower(hex(randomblob(16))),'host_key',?,'open',?,0,?)""",
                    (alert, now, now + EMAIL_RETRY_SECONDS),
                )
            return alert, True

    def host_key_alerts(self, state=None):
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM host_key_alerts WHERE ? IS NULL OR state=? ORDER BY first_seen DESC LIMIT 500",
                (state, state),
            ).fetchall()
        return [dict(row) for row in rows]

    def host_key_alert_get(self, alert):
        with self.connect() as db:
            row = db.execute("SELECT * FROM host_key_alerts WHERE id=?", (alert,)).fetchone()
        if row is None:
            raise KeyError(alert)
        return dict(row)

    def resolve_host_key_alerts(self, endpoint, presented, resolution):
        """Close open alerts once the endpoint connects with a trusted key again."""
        with self.connect() as db:
            if not db.execute(
                "SELECT 1 FROM host_key_alerts WHERE endpoint=? AND state='open' LIMIT 1", (endpoint,)
            ).fetchone():
                return 0
            return db.execute(
                """UPDATE host_key_alerts SET state=CASE WHEN presented=? THEN 'trusted' ELSE 'resolved' END,
                resolved_at=?,resolution=? WHERE endpoint=? AND state='open'""",
                (presented, time.time(), resolution, endpoint),
            ).rowcount

    def trust_host_key(self, alert):
        """Pin the key an open alert reports, replacing the pin the alert was raised against."""
        now = time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM host_key_alerts WHERE id=?", (alert,)).fetchone()
            if row is None:
                raise KeyError(alert)
            if row["state"] != "open":
                raise Conflict("host key alert is not open")
            if row["mode"] != "pin":
                raise Conflict(
                    "this endpoint is verified by NETOPS_KNOWN_HOSTS; replace its entry there to trust the new key"
                )
            current = db.execute("SELECT fingerprint FROM pins WHERE key=?", (row["endpoint"],)).fetchone()
            if current is not None and current["fingerprint"] != row["expected"]:
                raise Conflict("the pinned key changed since this alert; review the newer alert")
            db.execute(
                "INSERT OR REPLACE INTO pins VALUES (?,?,?,?,?)",
                (row["endpoint"], "ssh", row["presented"], now, now),
            )
            db.execute(
                """UPDATE host_key_alerts SET state=CASE WHEN presented=? THEN 'trusted' ELSE 'resolved' END,
                resolved_at=?,resolution='key trusted through the API' WHERE endpoint=? AND state='open'""",
                (row["presented"], now, row["endpoint"]),
            )
            return dict(db.execute("SELECT * FROM host_key_alerts WHERE id=?", (alert,)).fetchone())

    def pins(self):
        with self.connect() as db:
            return [dict(r) for r in db.execute("SELECT * FROM pins ORDER BY key")]

    def unpin(self, key):
        with self.connect() as db:
            if not db.execute("DELETE FROM pins WHERE key=?", (key,)).rowcount:
                raise KeyError(key)

    def set_webhooks(self, enabled):
        """Finishing jobs queue deliveries only while a webhook is configured on the API."""
        with self.connect() as db:
            if enabled:
                db.execute("INSERT OR IGNORE INTO options VALUES ('webhooks','enabled')")
            else:
                db.execute("DELETE FROM options WHERE key='webhooks'")
                db.execute("DELETE FROM webhook_deliveries WHERE state='pending'")

    def webhook_due(self, now, limit=50):
        with self.connect() as db:
            db.execute(
                """DELETE FROM webhook_deliveries WHERE (state='delivered' AND delivered<?)
                OR (state='failed' AND last_attempt<?)""",
                (now - 7 * 86400, now - 30 * 86400),
            )
            return [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM webhook_deliveries WHERE state='pending' AND next_attempt<=? ORDER BY seq LIMIT ?",
                    (now, limit),
                )
            ]

    def webhook_attempt(self, delivery, now):
        # Count the attempt before sending, so a later status change queues a new delivery rather
        # than renaming one the receiver may already have processed.
        with self.connect() as db:
            db.execute(
                "UPDATE webhook_deliveries SET attempts=attempts+1,last_attempt=? WHERE id=?", (now, delivery)
            )
            return dict(db.execute("SELECT * FROM webhook_deliveries WHERE id=?", (delivery,)).fetchone())

    def webhook_delivered(self, delivery, now):
        with self.connect() as db:
            db.execute(
                "UPDATE webhook_deliveries SET state='delivered',delivered=?,last_error=NULL WHERE id=?",
                (now, delivery),
            )

    def webhook_failed(self, delivery, error, retry_at):
        with self.connect() as db:
            db.execute(
                """UPDATE webhook_deliveries SET last_error=?,next_attempt=?,
                state=CASE WHEN ?>=expires THEN 'failed' ELSE 'pending' END WHERE id=?""",
                (error, retry_at, retry_at, delivery),
            )

    def webhook_retry(self, now=None):
        now = time.time() if now is None else now
        with self.connect() as db:
            return db.execute(
                "UPDATE webhook_deliveries SET state='pending',next_attempt=?,expires=? WHERE state='failed'",
                (now, now + WEBHOOK_RETRY_SECONDS),
            ).rowcount

    def webhook_summary(self, now=None, limit=20):
        now = time.time() if now is None else now
        with self.connect() as db:
            counts = dict(
                db.execute("SELECT state,count(*) FROM webhook_deliveries GROUP BY state").fetchall()
            )
            oldest = db.execute(
                "SELECT min(created) FROM webhook_deliveries WHERE state='pending'"
            ).fetchone()[0]
            failures = [
                dict(r)
                for r in db.execute(
                    """SELECT id,job,status,state,attempts,created,last_attempt,next_attempt,last_error
                    FROM webhook_deliveries WHERE last_error IS NOT NULL ORDER BY last_attempt DESC LIMIT ?""",
                    (limit,),
                )
            ]
        return {
            **{state: counts.get(state, 0) for state in ("pending", "delivered", "failed")},
            "oldest_pending_seconds": round(now - oldest, 1) if oldest is not None else None,
            "recent_failures": failures,
        }

    def set_email(self, enabled):
        """Finishing jobs queue reports only while the API has SMTP settings."""
        with self.connect() as db:
            if enabled:
                db.execute("INSERT OR IGNORE INTO options VALUES ('email','enabled')")
            else:
                db.execute("DELETE FROM options WHERE key='email'")
                db.execute("DELETE FROM email_deliveries WHERE state='pending'")

    def email_due(self, now, limit=20):
        with self.connect() as db:
            db.execute(
                """DELETE FROM email_deliveries WHERE (state IN ('delivered','skipped') AND last_attempt<?)
                OR (state='failed' AND last_attempt<?)""",
                (now - 7 * 86400, now - 30 * 86400),
            )
            return [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM email_deliveries WHERE state='pending' AND next_attempt<=? ORDER BY seq LIMIT ?",
                    (now, limit),
                )
            ]

    def email_attempt(self, delivery, now):
        """Count the attempt first, so a later status change queues a new report instead of
        changing one that may already have been sent. Returns None when a newer report for the
        same job or batch is queued, which then reports the newer state instead."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM email_deliveries WHERE id=?", (delivery,)).fetchone()
            if db.execute(
                "SELECT 1 FROM email_deliveries WHERE kind=? AND subject=? AND state='pending' AND seq>?",
                (row["kind"], row["subject"], row["seq"]),
            ).fetchone():
                db.execute(
                    "UPDATE email_deliveries SET state='skipped',last_attempt=?,last_error=? WHERE id=?",
                    (now, "superseded by a newer report", delivery),
                )
                return None
            db.execute(
                "UPDATE email_deliveries SET attempts=attempts+1,last_attempt=? WHERE id=?", (now, delivery)
            )
            return dict(db.execute("SELECT * FROM email_deliveries WHERE id=?", (delivery,)).fetchone())

    def email_last_sent(self, kind, subject):
        """The status (for a batch, the member status digest) of the last report sent."""
        with self.connect() as db:
            row = db.execute(
                """SELECT status FROM email_deliveries WHERE kind=? AND subject=? AND state='delivered'
                ORDER BY seq DESC LIMIT 1""",
                (kind, subject),
            ).fetchone()
            return row[0] if row else None

    def email_done(self, delivery, state, now, status=None, error=None):
        """Record a report as delivered, or skipped (with the reason in error)."""
        with self.connect() as db:
            db.execute(
                """UPDATE email_deliveries SET state=?,status=coalesce(?,status),last_error=?,
                delivered=CASE WHEN ?='delivered' THEN ? END WHERE id=?""",
                (state, status, error, state, now, delivery),
            )

    def email_failed(self, delivery, error, retry_at, permanent=False):
        with self.connect() as db:
            db.execute(
                """UPDATE email_deliveries SET last_error=?,next_attempt=?,
                state=CASE WHEN ? OR ?>=expires THEN 'failed' ELSE 'pending' END WHERE id=?""",
                (error, retry_at, permanent, retry_at, delivery),
            )

    def email_retry(self, now=None):
        now = time.time() if now is None else now
        with self.connect() as db:
            return db.execute(
                "UPDATE email_deliveries SET state='pending',next_attempt=?,expires=? WHERE state='failed'",
                (now, now + EMAIL_RETRY_SECONDS),
            ).rowcount

    def email_summary(self, now=None, limit=20):
        now = time.time() if now is None else now
        with self.connect() as db:
            counts = dict(db.execute("SELECT state,count(*) FROM email_deliveries GROUP BY state").fetchall())
            oldest = db.execute("SELECT min(created) FROM email_deliveries WHERE state='pending'").fetchone()[
                0
            ]
            failures = [
                dict(r)
                for r in db.execute(
                    """SELECT id,kind,subject,status,state,attempts,created,last_attempt,next_attempt,last_error
                    FROM email_deliveries WHERE state IN ('pending','failed') AND last_error IS NOT NULL
                    ORDER BY last_attempt DESC LIMIT ?""",
                    (limit,),
                )
            ]
        return {
            **{state: counts.get(state, 0) for state in ("pending", "delivered", "skipped", "failed")},
            "oldest_pending_seconds": round(now - oldest, 1) if oldest is not None else None,
            "recent_failures": failures,
        }

    def milestones(self, job, limit=80):
        """Start, finish and decision events for a report timeline, without polling samples."""
        with self.connect() as db:
            return [
                {**dict(r), "data": json.loads(r["data"])}
                for r in db.execute(
                    r"""SELECT time,step,data FROM events WHERE job=? AND (step LIKE '%\_started' ESCAPE '\'
                    OR step LIKE '%\_completed' ESCAPE '\' OR step LIKE '%\_requested' ESCAPE '\'
                    OR step IN ('completed','failed','cancel_acknowledged','manual_validation_applied',
                    'suspending_after_failed_validation','operator_resolution','start_window_expired',
                    'operator_action','validation_gate_accepted'))
                    ORDER BY seq LIMIT ?""",
                    (job, limit),
                )
            ]

    def worker_seen(self, worker, job=None, state="available", queues=None):
        # Each heartbeat carries the release of the code running in that worker process.
        with self.connect() as db:
            db.execute(
                """INSERT INTO workers(id,heartbeat,job,state,queues,version) VALUES (?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET heartbeat=excluded.heartbeat,job=excluded.job,
                state=excluded.state,queues=coalesce(excluded.queues,workers.queues),version=excluded.version""",
                (worker, time.time(), job, state, json.dumps(list(queues)) if queues else None, __version__),
            )

    def worker_list(self, seconds=120):
        with self.connect() as db:
            return [
                {
                    **dict(row),
                    # Workers from releases before queues claimed from every queue.
                    "queues": json.loads(row["queues"]) if row["queues"] else list(QUEUES),
                    "online": row["state"] != "stopped" and row["heartbeat"] >= time.time() - seconds,
                }
                for row in db.execute("SELECT * FROM workers ORDER BY id")
            ]

    def queue_summary(self, seconds=120):
        """Backlog and workers per queue. due excludes jobs waiting for a future start_at; workers are
        the queue's pool (first choice) and fallback_workers the other online workers that claim from it."""
        now = time.time()
        summary = {
            q: {"queue": q, "queued": 0, "due": 0, "running": 0, "oldest_due_wait_seconds": None}
            for q in QUEUES
        }
        with self.connect() as db:
            for row in db.execute(
                """SELECT queue,status,count(*) AS jobs,
                min(CASE WHEN start_at IS NULL OR start_at<=? THEN created END) AS oldest,
                sum(start_at IS NULL OR start_at<=?) AS due
                FROM jobs WHERE status IN ('queued','running') GROUP BY queue,status""",
                (now, now),
            ):
                item = summary[row["queue"]]
                if row["status"] == "running":
                    item["running"] = row["jobs"]
                else:
                    item.update(
                        queued=row["jobs"],
                        due=row["due"],
                        oldest_due_wait_seconds=round(now - row["oldest"], 1) if row["oldest"] else None,
                    )
        workers = [w for w in self.worker_list(seconds) if w["online"]]
        for item in summary.values():
            pool = [w for w in workers if w["queues"][0] == item["queue"]]
            item.update(
                workers=len(pool),
                busy_workers=sum(w["state"] == "busy" for w in pool),
                fallback_workers=sum(item["queue"] in w["queues"][1:] for w in workers),
            )
        return list(summary.values())
