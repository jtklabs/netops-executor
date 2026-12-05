# NetOps Executor

A standalone remote for a central controller, with a versioned API, web console,
CLI and durable SQLite queue. It runs F5 upgrades over **SSH/SFTP only**, PAN-OS
firewall upgrades through **Panorama's XML API**, Arista EOS, Cisco IOS XE
(Catalyst 9300, 9350, 3650 and 3850) and classic IOS (Catalyst 2960-X/2960-XR) switch
upgrades, FortiGate (FortiOS 7.4), and Opengear IM7200 upgrades over **SSH**, arbitrary SSH commands, HTTPS
requests (including Panorama requests targeting a firewall), asynchronous SNMP
(v1, v2c and v3) walks, and Nmap SSH/HTTPS cipher scans. It has no NetBox dependency.

The main application submits jobs and polls their results. F5 and PAN-OS upgrade
sequencing, reconnection, HA checks, backups and validation live on the remote.
For generic commands, the main application interprets the returned output and
submits a **separate** remediation job, optionally linked with `parent_job_id`.

API and worker processes share one local SQLite database, image cache, backup
root and credential keyring. Production remotes run natively under systemd on
**Ubuntu 24.04 or RHEL 9**, all on **one host**; Docker Compose is for local testing.
SQLite WAL must not be placed on NFS/SMB or shared between hosts. Separate remotes
have independent reservations: the central application must assign an entire HA
pair/batch to one remote and prevent overlap across remotes.

Upgrading a deployment to 0.27? Follow the post-deployment checklist in
[docs/upgrade-to-0.27.md](docs/upgrade-to-0.27.md).

## API contract

All `/api/v1` routes require `Authorization: Bearer <NETOPS_API_TOKEN>`. The token
is a shared service identity loaded from `.env` or the service environment.
`/docs` and `/openapi.json` expose the schema; `/healthz` reports API availability and
the release `version`, which the console header also shows. `GET /api/v1/workers`
reports worker heartbeats, claim order and the release each worker runs, and `GET /api/v1/queues`
the backlog per queue. The web console at `/`
keeps the token only in tab memory and uses the same API. It has five tabs, and
lists and details scroll on their own:

- **Overview**: what needs you (held for review or recovery), what is running, open
  batches with their progress, and every queued job with why it is waiting. The
  counters in the top bar open the matching jobs.
- **Jobs**: the job list beside the selected job. Filter by IP, device or job ID, by
  job type (one kind, a platform, or all upgrades), by status, and by batch. Each job
  shows its batch and wave; clicking the batch narrows the list to that batch. The
  detail shows the summary, open validation findings, the IOS XE validation report,
  gate decisions, files, the timeline and every event, with manually complete,
  manually fail and cancel for any job kind.
- **Batches**: batches of every platform, open or finished, with each wave's jobs
  and the batch-level complete, fail and cancel.
- **New request**: every job and batch type the API accepts, grouped by platform,
  each with a JSON example, the request's field reference, a step preview where the
  API has one, and submit.
- **System**: workers, queues, changed SSH host keys, credential profiles (never
  secrets) and webhook and email delivery.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/v1/devices` | Optional inventory IDs and connection addresses |
| POST | `/api/v1/plan` | Normalize a single upgrade and show inherited steps without device access |
| POST | `/api/v1/jobs` | Queue one F5 upgrade/backup/validation job |
| POST | `/api/v1/upgrade-batches` | Queue ordered waves with per-wave concurrency |
| GET | `/api/v1/upgrade-batches` or `/{id}` | Batches of every platform: membership, wave progress, item results and `created` |
| POST | `/api/v1/panos/plan` | Normalize a PAN-OS upgrade and show its steps without device access |
| POST | `/api/v1/panos/jobs` | Queue one PAN-OS firewall upgrade through Panorama |
| POST | `/api/v1/panos/upgrade-batches` | Queue ordered PAN-OS waves by serial with per-wave concurrency |
| POST | `/api/v1/eos/plan` | Normalize an Arista EOS upgrade and show its steps without device access |
| POST | `/api/v1/eos/jobs` | Queue one Arista EOS switch upgrade |
| POST | `/api/v1/eos/upgrade-batches` | Queue ordered EOS waves by inventory ID or IP with per-wave concurrency |
| POST | `/api/v1/iosxe/plan` | Normalize a Cisco IOS XE upgrade and show its steps without device access |
| POST | `/api/v1/iosxe/jobs` | Queue one Cisco IOS XE switch or stack upgrade |
| POST | `/api/v1/iosxe/upgrade-batches` | Queue ordered IOS XE waves by inventory ID or IP with per-wave concurrency |
| POST | `/api/v1/iosxe/config-compare` | Compare two running configurations the way IOS XE validation does |
| POST | `/api/v1/ios/plan` | Normalize a Catalyst 2960-X classic IOS upgrade and show its steps without device access |
| POST | `/api/v1/ios/jobs` | Queue one Catalyst 2960-X switch or stack upgrade |
| POST | `/api/v1/ios/upgrade-batches` | Queue ordered 2960-X waves by inventory ID or IP with per-wave concurrency |
| POST | `/api/v1/opengear/plan` | Normalize an IM7200 upgrade without device access |
| POST | `/api/v1/opengear/jobs` | Queue one IM7200 firmware upgrade or preload |
| POST | `/api/v1/opengear/upgrade-batches` | Queue ordered IM7200 waves with per-wave concurrency |
| POST | `/api/v1/fortigate/plan` | Normalize a FortiGate upgrade and show its steps without device access |
| POST | `/api/v1/fortigate/jobs` | Queue one FortiGate or FGCP cluster upgrade |
| POST | `/api/v1/fortigate/upgrade-batches` | Queue ordered FortiGate waves with per-wave concurrency |
| POST | `/api/v1/password-rotation/plan` | Validate an account rotation request without device access |
| POST | `/api/v1/password-rotation/jobs` | Queue local account creation or password rotation over SSH |
| POST | `/api/v1/ssh/jobs` | Queue one or more SSH commands |
| POST | `/api/v1/http/jobs` | Queue one or more HTTPS requests |
| GET | `/api/v1/http/targets` | Configured HTTP targets |
| POST | `/api/v1/cipher-scans` | Queue a single-IP SSH/HTTPS cipher scan |
| GET | `/api/v1/cipher-scans/{id}` | Scan status, structured cipher data and readable output |
| POST | `/api/v1/snmp/walks` | Queue SNMP v1/v2c/v3 subtree walks (GETBULK with fallback), GETs and discovery; optional request `credentials` are tried before saved profiles ([details](#snmp-walks)) |
| GET | `/api/v1/snmp/walks/{id}` | Walk status and per-root progress |
| GET | `/api/v1/snmp/walks/{id}/results?after=0&limit=500` | Paginated partial/final rows |
| GET | `/api/v1/jobs?limit=100&offset=0` or `/jobs/{id}` | Jobs and full results/credential audit. `search` finds an IP (exactly, plus its inventory ID), device, kind or job ID; `status` takes statuses or `active`; `kind` takes job kinds (comma-separated); `batch` takes a batch ID. Each job carries `batch` (`id`, `name`, `wave`) when it belongs to one |
| GET | `/api/v1/jobs/{id}/summary` | The job's report for any job kind: facts, what needs attention, gate decisions and a timeline of milestones |
| GET | `/api/v1/activity` | What is running, which jobs hold a device (needs review, needs recovery) and the queued jobs each one blocks, and why every queued job is waiting |
| GET | `/api/v1/queues` | Queued, due and running jobs and workers per queue |
| GET | `/api/v1/webhooks` | Webhook configuration and delivery backlog |
| POST | `/api/v1/webhooks/test` or `/retry` | Send a signed `ping`, or requeue failed deliveries |
| GET | `/api/v1/email` | SMTP relay and email report backlog |
| POST | `/api/v1/email/test` or `/retry` | Send a test message, or requeue failed reports |
| GET | `/api/v1/jobs/{id}/events?after=0&limit=500` | Ordered events; advance cursor to last `seq` |
| GET | `/api/v1/jobs/{id}/backup` | Download completed UCS backup (or the first PAN-OS config backup) |
| GET | `/api/v1/jobs/{id}/artifacts/{name}` | Download a saved PAN-OS running config or tech support file |
| POST | `/api/v1/jobs/{id}/complete`, `/fail` or `/cancel` | Manually complete, manually fail or cancel a job ([operator actions](#operator-actions)) |
| POST | `/api/v1/upgrade-batches/{id}/complete`, `/fail` or `/cancel` | The same for a whole batch |
| POST | `/api/v1/jobs/{id}/rollback` | Reboot to the original recorded volume |
| GET | `/api/v1/credentials` | Credential metadata only |
| PUT | `/api/v1/credentials/{profile}` | Idempotent full replacement/upsert (SSH, SNMP v1/v2c/v3, HTTP, UCS, F5 admin) |
| POST | `/api/v1/credentials/rotate` | Re-encrypt records using the first key in the keyring |

Job creation returns HTTP `202` with an `id`, `kind`, `status`, normalized
`request`, `result`, `lock_held`, credential audit and validation gates. Poll
`GET /api/v1/jobs/{id}`. Batch creation returns a batch ID and `status_url`, child
job IDs, wave progress and item statuses. No synchronous device work occurs in
API handlers.

Use a durable, unique `Idempotency-Key` for each submission, batch or rollback. Reuse the **same key and body** after a lost API response.
A conflicting reuse returns `409`. Invalid input is `422`, missing resources
`404`, and invalid authentication `401`. Validation errors exclude submitted
values so malformed credential requests do not echo passwords.

Terminal job states are `succeeded`, `completed_with_warnings`, `failed`,
`cancelled`, `expired`, `recovery_required` and `manually_completed` (`resolved`
only on jobs released before 0.40.0). `needs_review` waits at a validation gate
for an operator action; it is not completion. `queued` and `running` need continued
polling. `recovery_required` and `needs_review` hold the device: inspect
`lock_held`. Batch `needs_attention` requires action on its items; `completed`
means every item passed its wave barrier. A batch an operator closed reports
`manually_completed`, `failed` or `cancelled` (`closing` while a job it resumed
finishes).

## Job start windows

Every job submission accepts optional `start_at` and `latest_start_at`, including
F5 jobs, rollback requests, SSH commands, HTTP requests, SNMP walks and cipher
scans. For example, `POST /api/v1/cipher-scans`:

```json
{
  "device_ip": "192.0.2.10",
  "protocol": "https",
  "port": 8443,
  "start_at": "2026-11-01T02:00:00Z",
  "latest_start_at": "2026-11-01T04:00:00Z"
}
```

- `start_at` is the earliest allowed start. Omitted, null or in the past means
  eligible as soon as a worker and the required resources are available.
- `latest_start_at` is the latest allowed start, inclusive. Omitted or null means
  no start deadline. If an unstarted job misses it, the job becomes `expired`,
  with `result.error_code: "start_window_expired"` and an event of the same name.
  A request with an already-past deadline is accepted as an expired job and never
  dispatched. Past `start_at` alone does not expire a job.
- Use ISO 8601 timestamps with `Z` or an explicit UTC offset, such as
  `2026-11-01T02:00:00-05:00`. The API normalizes them to UTC. Dates without a time,
  timezone-free timestamps and numeric Unix inputs are rejected. If both are
  supplied, `latest_start_at` must be at or after `start_at`; otherwise `422`.

These are queue admission windows, not execution or completion deadlines.
Workers poll for eligible jobs; exact-time dispatch is not guaranteed. A future
job stays `queued`, holds no device reservation and does not block other ready
jobs. At claim, the worker admits the job and records `started_at` as Unix
seconds, matching the existing `created`/`updated` format. Jobs also expose the
normalized `start_at` and `latest_start_at` at the response top level. Start
windows are checked atomically with worker claims and persist across restarts.
A reservation attempt that defers before work clears `started_at` and is subject
to the window again. F5 HA discovery can occur during that attempt. Actual
commands and reboot may occur later within an admitted workflow.

Once started, crossing `latest_start_at` does not cancel or interrupt a job.
An operator's manual-validation continuation retains the original start and can
resume after the deadline. Runtime timeout and cancellation controls continue to
apply separately. An expired job can be marked manually done using the existing
endpoint; to actually run it, submit a new job/window with a new idempotency key.
Repeating the original request/key returns its original job, including expiry.

For an upgrade batch, put a shared window at the top level:

```json
{
  "name": "maintenance-window",
  "start_at": "2026-11-01T02:00:00Z",
  "latest_start_at": "2026-11-01T06:00:00Z",
  "defaults": {"create_ucs": true},
  "overrides": {
    "192.0.2.20": {"start_at": "2026-11-01T03:00:00Z"}
  },
  "waves": [
    {"wave": 1, "upgrade_at_a_time": 1, "ips": ["192.0.2.10"]},
    {"wave": 2, "upgrade_at_a_time": 1, "ips": ["192.0.2.20"]}
  ]
}
```

The shared window applies to **each device job**, including later waves.
`defaults` and per-IP `overrides` can set individual windows, but cannot widen
the batch window: the effective earliest start is the later time and the
effective deadline is the earlier time. Empty intersections are rejected.
The normal wave barriers, concurrency limits and HA reservations still apply.
An expired item makes the batch `needs_attention` and blocks later waves until
that item is manually completed; expiry never silently counts as success.

Swagger includes the fields on each submission schema. The CLI `plan`, `submit`
and `rollback` commands accept `--start-at` and `--latest-start-at`; JSON requests
use the same fields. Upgrading from an older release adds nullable scheduling
columns without replacing jobs or credentials. Unscheduled jobs keep their
existing behavior. For legacy jobs already started or completed, `started_at`
is backfilled from `created` because the exact historical start was not stored.
Deploy API and workers together using the existing stop/drain deployment flow;
older workers do not enforce start windows.

## Job queues and worker pools

Every job is in one of three queues, so a manual run never waits behind a large
recurring backlog:

| Queue | Use | Default for |
| --- | --- | --- |
| `priority` | Operator-initiated work that must start next ("run now") | Rollbacks and password rotations |
| `upgrade` | Firmware upgrades | F5, PAN-OS, EOS, IOS XE, IOS, FortiGate and Opengear jobs and batches |
| `scheduled` | Recurring bulk work, such as nightly SNMP walks for every device | SSH, HTTP, SNMP and cipher-scan jobs |

Every submission accepts `"queue"` to override the default: single jobs of every
kind, batches, rollbacks and validation decisions, where it moves the resumed job
(omitted, the job stays in its queue). A batch's `queue` applies to its members; a
member's `defaults` or `overrides` entry can set its own. Every JSON example in the
console's New request tab shows the field. The central application should send `"queue": "priority"` for
manual runs; unmarked SSH, HTTP, SNMP and cipher-scan jobs land in `scheduled`.
Responses report the queue the job is in. Omitting `queue` keeps the stored request,
and therefore idempotent replays, identical to earlier releases.

Workers come in two pools. Each claims from its pool's queue first, then from the
other pool's queue, then scheduled work, so no worker idles while any queue has an
eligible job:

| Pool | Claim order |
| --- | --- |
| `priority` | priority, upgrade, scheduled |
| `upgrade` | upgrade, priority, scheduled |
| none | priority, upgrade, scheduled |

Scheduled work has no pool of its own: every worker takes it once the priority and
upgrade queues have nothing eligible. Within a queue, jobs run oldest first. Start
windows, device and HA reservations, wave `upgrade_at_a_time` limits and validation
pauses still apply, and a running job is never interrupted for a higher-priority one,
so a new priority job starts when the next worker finishes its current job. A
priority worker that takes an upgrade is busy until that upgrade finishes, which can
be hours. A worker started with `--queue` claims from exactly the listed queues in
that order, for example `--queue priority,scheduled` for a worker that never takes
upgrades.

Set pool sizes with `executor_workers` in Ansible, or `NETOPS_PRIORITY_WORKERS` and
`NETOPS_UPGRADE_WORKERS` for Docker Compose. With systemd alone, the instance name
selects the pool:

```bash
systemctl enable --now netops-executor-worker@priority-{1..4} netops-executor-worker@upgrade-1
```

`GET /api/v1/queues` (CLI `netops-executor queues`) reports per queue the `queued`
jobs, the `due` ones whose start time has passed, `running` jobs, the age of the
oldest due job (`oldest_due_wait_seconds`), the pool's `workers` and
`busy_workers`, and `fallback_workers` (other online workers that also claim from
it). `GET /api/v1/workers` shows each worker's claim order.

Upgrading adds the queue column and assigns existing jobs their default queue.
Workers from earlier releases, and numbered instances such as
`netops-executor-worker@1`, have no pool and claim in the default order.

## Completion webhooks

Set `NETOPS_WEBHOOK_URL` and `NETOPS_WEBHOOK_TOKEN` and the remote POSTs each job to
the central application when it finishes, with `Authorization: Bearer <token>`, so the
application does not have to keep polling a large backlog. The token is at least 16
printable characters without spaces, issued by the receiving application. In Ansible,
set `executor_webhook_url` and `executor_webhook_token` (from Vault). The URL must be
HTTPS, except to this host; `NETOPS_WEBHOOK_CA_FILE` trusts a private CA. Polling keeps
working unchanged.

A delivery is queued in the same database transaction as the status change, whichever
worker or API call makes it:

| Event | Sent when the job becomes |
| --- | --- |
| `job.finished` | `succeeded`, `completed_with_warnings`, `failed`, `cancelled`, `expired`, `recovery_required` or `manually_completed` |
| `job.needs_review` | `needs_review` (an upgrade waiting at a validation gate for an operator action) |

```json
{
  "event": "job.finished",
  "delivery_id": "6f1c0e...",
  "status": "succeeded",
  "executor_version": "0.16.0",
  "job": {"id": "...", "kind": "snmp_walk", "status": "succeeded", "queue": "scheduled", "result": {}},
  "snmp_results": {"id": "...", "status": "succeeded", "finished": true, "rows": [], "next_cursor": 3900, "has_more": false}
}
```

`job` is the same record as `GET /api/v1/jobs/{id}`, read when the webhook is sent;
`status` is the status that queued it. If the job has moved on since (for example
`recovery_required` then `failed` by an operator), `job` shows the newer state and a later delivery
follows. SNMP walks add `snmp_results`, the first `NETOPS_WEBHOOK_MAX_ROWS` rows
(default 10,000; 0 sends none) in the same shape as the results endpoint. When
`has_more` is true, read the rest with `?after=<next_cursor>`.

Headers: `Authorization: Bearer <token>`, `X-NetOps-Event`, `X-NetOps-Delivery` (the
same on every retry) and `X-NetOps-Timestamp` (Unix seconds). Optionally set
`NETOPS_WEBHOOK_SECRET` (at least 32 characters; `executor_webhook_secret` in Ansible)
to also send `X-NetOps-Signature`: `sha256=` and the hex HMAC-SHA256 of
`<timestamp>.<raw body>` keyed with the secret, which proves the body was not altered.
Verify it against the raw request bytes and reject old timestamps:

```python
import hashlib, hmac, time


def verified(secret: bytes, headers, body: bytes) -> bool:
    timestamp = headers["X-NetOps-Timestamp"]
    expected = "sha256=" + hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return (
        hmac.compare_digest(expected, headers["X-NetOps-Signature"])
        and abs(time.time() - int(timestamp)) < 300
    )
```

Any 2xx response is success. Anything else, a timeout (10 seconds) or a connection
error is retried after 5, 10, 20 seconds and so on, up to every 10 minutes, for 72
hours; while the receiver is failing, the remote pauses all deliveries for the same
backoff instead of trying each one. Delivery is at least once: deduplicate on
`delivery_id`, and treat the job's `updated` time as the order. The API process sends
webhooks, so deliveries wait while it is stopped and resume when it starts.
Redirects are not followed.

`GET /api/v1/webhooks` reports `pending`, `delivered` and `failed` counts, the oldest
pending delivery's age and the most recent errors. `POST /api/v1/webhooks/retry`
requeues deliveries that gave up, for another 72 hours, and `POST /api/v1/webhooks/test`
sends a signed `{"event": "ping"}` and returns the receiver's status. Delivered records
are kept for 7 days and failed ones for 30. Jobs that finish while no webhook is
configured are not sent later.

## Email reports

Add `notify_email` to any job or batch request, as one address or a list of up to 20, and
the remote emails an HTML report (with a plain-text part) when the work finishes:

```json
{"name": "dc1-f5-november", "notify_email": ["netops@example.com", "change-board@example.com"], "defaults": {}, "waves": []}
```

| Request | Report |
| --- | --- |
| A job | One report when the job becomes `succeeded`, `completed_with_warnings`, `failed`, `cancelled`, `expired`, `recovery_required` or `manually_completed`. A later status, such as `failed` after `recovery_required`, sends another. `needs_review` sends none. |
| A batch (`notify_email` at the top level) | One report for the whole batch when every device has passed, or when nothing more can run: no device is running or waiting for review, and every device left waits behind an earlier wave that did not pass. If an operator then moves the batch on, a new report follows when it settles again. |
| Batch `defaults` or `overrides` | Each of those devices also gets its own job report. |

An F5 report shows the device and its inventory name, the software before and after (version,
build and volume), start, finish and duration, the HA role and sync-failover group, the drain
(connections before and after, and why it ended), the reused volume or the UCS backup, config
sync, the ASM request log check, WAF policy counts, the traffic object table from `ltm_report`
with every object that changed state (up to 25 per category; the job record has the rest),
operator validation decisions and a timeline of the main steps. A "Needs attention" box at the
top names the error, what to do for `recovery_required`, forced full-load syncs, accepted
differences and sign-ins with more than one credential profile. Other job kinds get the same
summary, notes and timeline. A batch report adds a wave table, a device table (status,
software, duration, traffic object changes) and the detail of every device with notes or
changes.

Set the relay in `service.env` (Ansible: `executor_smtp_host`, `executor_smtp_from`,
`executor_smtp_username` and `executor_smtp_password` from Vault):

| Setting | Default | Meaning |
| --- | --- | --- |
| `NETOPS_SMTP_HOST` | none | Relay host; setting it turns reports on |
| `NETOPS_SMTP_FROM` | required | Sender, `netops@example.com` or `NetOps Executor <netops@example.com>` |
| `NETOPS_SMTP_SECURITY` | `starttls` | `starttls`, `ssl` (implicit TLS) or `none` (plain text) |
| `NETOPS_SMTP_PORT` | 587, or 465 for `ssl` | Relay port |
| `NETOPS_SMTP_USERNAME`, `NETOPS_SMTP_PASSWORD` | none | Both or neither; not allowed with `none` unless the relay is on this host |
| `NETOPS_SMTP_CA_FILE` | system CAs | CA bundle for a private relay certificate |

A request with `notify_email` is refused with 409 while no relay is configured. A report is
queued in the same database transaction as the status change, and the API process sends it, as
it does webhooks. Connection errors and temporary (4xx) refusals are retried after 30, 60, 120
seconds and so on, up to every 10 minutes, for 72 hours, and all reports wait while the relay
is failing. A permanent (5xx) refusal of the sender, the message or every recipient is not
retried. Recipients refused while others were accepted are recorded on the delivery.

`GET /api/v1/email` reports the relay and the `pending`, `delivered`, `skipped` and `failed`
counts with recent errors. `POST /api/v1/email/test` with `{"to": ["netops@example.com"]}`
sends a test message and returns `{"sent": true, "refused": [], "error": null}`.
`POST /api/v1/email/retry` requeues reports that gave up. Records are kept for 7 days, or 30
when failed. Jobs that finish while no relay is configured are not emailed later.

## SSH and HTTPS cipher scans

Submit `POST /api/v1/cipher-scans` with the usual bearer token and an optional
`Idempotency-Key`. The API returns `202` with a job ID immediately. Workers run
Nmap locally on the remote; no device login or credential profile is needed.

HTTPS on a nonstandard port, optionally selecting a TLS virtual host:

```json
{
  "device_ip": "192.0.2.10",
  "protocol": "https",
  "port": 8443,
  "server_name": "management.example.com",
  "job_timeout": 300
}
```

SSH with the default port:

```json
{"device_ip": "192.0.2.10", "protocol": "ssh"}
```

`device_ip` accepts one IPv4 or IPv6 address. Hostnames, ranges, arbitrary Nmap
arguments and scripts are not accepted. `protocol` is `ssh` or `https`; omitted
or null `port` becomes 22 or 443 respectively. Any explicit TCP port from 1 to
65535 is allowed for either protocol. `job_timeout` defaults to 300 seconds and
is bounded to 1–3600 seconds. `server_name` is optional and HTTPS-only; it sends
TLS SNI without changing or resolving the target IP. Use ASCII/punycode DNS names.

Poll `GET /api/v1/cipher-scans/{id}` or the generic `GET /api/v1/jobs/{id}`.
While `queued` or `running`, continue polling. The dedicated response schema,
request fields and interactive requests are available under **Cipher scans** in
`/docs`. A successful HTTPS result has this shape (illustrative, abbreviated):

```json
{
  "id": "<job-id>",
  "kind": "cipher_scan",
  "status": "succeeded",
  "result": {
    "nmap_version": "7.95",
    "script": "ssl-enum-ciphers",
    "port_state": "open",
    "data": {
      "TLSv1.2": {
        "ciphers": [
          {"name": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "strength": "A"}
        ],
        "cipher preference": "server"
      },
      "least strength": "A"
    },
    "output": "Human-readable NSE output including any warnings",
    "exit_code": 0,
    "error_code": null,
    "error": null
  }
}
```

`result.data` preserves Nmap's structured script output: SSH algorithm categories
map to arrays, including encryption ciphers, key exchanges, host keys, MACs and
compression. Direction-specific categories remain separate when Nmap reports
different client/server lists. HTTPS results contain protocol-version tables,
cipher objects, preference and any warnings reported by Nmap. Fields and protocol
coverage depend on the installed Nmap version; missing data is not proof that a
protocol or cipher is disabled. Grades come from Nmap, not an application
compliance policy. The main application can evaluate the structured results.

Closed/filtered ports, missing cipher data, tool errors, timeouts and excessive
output produce `failed` with an `error_code` and `error`; they never become a
successful empty assessment. `result.stderr`, `exit_code`, port state and readable
output are retained when available. `succeeded` means enumeration returned cipher
data, not that the configuration is secure or the enumeration is exhaustive.
Cancel with `POST /api/v1/jobs/{id}/cancel`; workers terminate the Nmap process
group. Events use the existing `/api/v1/jobs/{id}/events` endpoint. Scan jobs on
the same IP/port are serialized; different targets can use multiple workers.
A stale scan worker becomes `failed`, releases its scan reservation and is not
automatically retried. Nmap's own host/script deadlines also bound a scan if its
worker is killed abruptly.

Scans use unprivileged TCP connect mode and only the selected
[`ssh2-enum-algos`](https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html) or
[`ssl-enum-ciphers`](https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html) script.
The script is explicitly forced on the requested port, so a nonstandard port
works without relying on service-name detection. HTTPS cipher enumeration makes
multiple TLS connections. Total captured Nmap output is limited to 4 MiB.
Docker and the Ubuntu 24/RHEL 9 Ansible playbook install the OS `nmap` package
including its NSE scripts; manual installations must install it on every worker.
No root user, raw-socket capability or privileged container is needed.

## Upgrade payload

```json
{
  "name": "Change123",
  "defaults": {
    "install": true,
    "reboot": true,
    "allowed_source_versions": ["16.1.5"],
    "images": [{
      "name": "BIGIP-approved.iso",
      "kind": "image",
      "version": "17.1.2",
      "build": "0.0.5",
      "sha256": "REPLACE_WITH_64_CHARACTER_SHA256"
    }],
    "backup_directory": "Change123",
    "admin_password": {"credential_profile": "f5-admin-standard"},
    "standalone_drain": {
      "enabled": true,
      "remaining_connections": 100,
      "plateau_percent": 5,
      "timeout_seconds": 600,
      "reboot_on_timeout": true
    },
    "ha_policy": {
      "allow_active_first": true,
      "require_healthy_peer": true,
      "sync_after_upgrade": true
    },
    "validation_policy": {
      "noncritical_differences": "warn",
      "on_timeout": "needs_review",
      "consecutive_passes": 2,
      "settling_seconds": 30
    },
    "validation_timeout": 600
  },
  "waves": [
    {"wave": 1, "upgrade_at_a_time": 2, "ips": ["192.0.2.10", "192.0.2.11", "192.0.2.12"]},
    {"wave": 2, "upgrade_at_a_time": 1, "ips": ["192.0.2.20", "192.0.2.21"]}
  ],
  "overrides": {
    "192.0.2.12": {"target_volume": "HD1.3", "credential_profiles": ["ssh-local"]}
  }
}
```

Send this to `/api/v1/upgrade-batches`. For a single job, send the defaults plus
`"device":"192.0.2.10"` to `/api/v1/jobs`. Device can be an inventory ID or IP.
Version/build examples are illustrative; your allowlist is the upgrade policy,
not an embedded vendor compatibility database.

Omit `target_volume` to discover a destination: prefer an inactive complete
volume matching the final requested version/build, otherwise reuse the lowest
eligible inactive volume for installation, otherwise create the next volume on
the active disk. A reboot-only request requires a matching existing volume.
The active volume is always preserved as the rollback target. The selected volume
is recorded in `result.target_volume`. Never pass an administrative partition
such as `/Common` as a boot volume.

Omit `credential_profiles` to try all enabled, eligible profiles for that
transport, ordered by `priority` then profile ID. An explicit list restricts the
attempts and establishes their initial order. A connection prefers its last
successful profile on reconnect, then falls back after authentication rejection.
Inventory/HTTP target defaults may restrict the eligible profiles for a target.

| Upgrade option | Behavior/default |
| --- | --- |
| `stage_only` | Preload: upload and verify `images` only, ahead of the window (see below) |
| `transfer` | Upload images from `NETOPS_IMAGE_ROOT`; verify SHA-256 and vendor catalog metadata |
| `images` | Ordered `{name,sha256,version,build,kind}`; optional HTTPS `source_url` downloads to local cache |
| `images_on_device` | Skip inherited upload; still verify checksum/metadata |
| `create_ucs` | Save config, create UCS, download and verify size/checksum |
| `ucs_unencrypted` | Implies UCS; no encryption passphrase, private keys remain included |
| `ucs_credential` | Optional UCS passphrase profile; otherwise first eligible UCS profile |
| `backup_directory` | Relative directory beneath `NETOPS_BACKUP_ROOT`; implies UCS |
| `install` | Implies UCS, transfer unless already on device, image checks, installation and configuration copy |
| `reboot` | Implies UCS and configuration copy; verify new boot identity and exact volume/version/build |
| `expected_version`, `expected_build` | Required for reboot-only; inferred from final image when installing |
| `allowed_source_versions` | Required exact running-version allowlist for install/reboot; a hotfix-only install defaults to the hotfix's own release |
| `approved_models` | Optional allowlist matching marketing name or platform ID |
| `license_check_date` | Optional minimum license service-check date, `YYYY-MM-DD` |
| `minimum_free_bytes` | Required free reserve on image filesystem; default 1,500,000,000 bytes |
| `clean_old_images` | Opt-in deletion of catalogued old installers, excluding requested images and the base image a requested hotfix needs, if space is insufficient |
| `install_timeout` | Per-image install and configuration-copy timeout; default 3600 seconds |
| `reboot_timeout` | Verified reboot timeout; default 900 seconds |
| `validation_timeout` | Bounded validation window; default 600, maximum 86400 seconds |

### Engineering hotfixes

An engineering hotfix (`Hotfix-BIGIP-<version>.<build>-ENG.iso`) patches the
release a device already runs. Send only the hotfix, as `kind: hotfix`, with the
version and build F5 lists for it:

```json
{
  "device": "192.0.2.10",
  "install": true,
  "reboot": true,
  "images": [{
    "name": "Hotfix-BIGIP-17.1.1.3.0.12.5-ENG.iso",
    "kind": "hotfix",
    "version": "17.1.1.3",
    "build": "0.12.5",
    "sha256": "REPLACE_WITH_64_CHARACTER_SHA256"
  }],
  "backup_directory": "CHG-EHF"
}
```

- It runs through the same job as an upgrade: UCS backup, HA checks and standby
  first, drain, installation on the spare volume, reboot, and validation. The
  previous volume stays as the rollback target.
- `allowed_source_versions` defaults to the hotfix's release, so only a device
  already running 17.1.1.3 is patched. Set it yourself to allow others.
- BIG-IP builds the new volume from that release's base image
  (`BIGIP-17.1.1.3-0.0.5.iso`), which must be verified in `/shared/images`. It
  usually still is from the original install. The job checks before changing
  anything, refuses with a clear message if the base image is missing, and records
  it in `result.base_images`. If it is missing, add it to `images` first, as
  `kind: image`, followed by the hotfix.
- A device already running the hotfix's version and build is reported in
  `result.already_running` and left untouched, so a batch can be re-run.
- The same body works in `defaults` of an upgrade batch, and with `stage_only` to
  upload the hotfix ahead of the window, which also checks for the base image.

The installer reuses an exact final version/build when available. A target
volume that already runs the final version/build skips the image transfer, image
checks, free-space reserve and installation, and `result.reused_volume` names it.
An explicit `target_volume` is still honored. **It always saves the current
configuration and runs `cpcfg --source=<current> <target>`, including reused
volumes.** It requires a verified zero exit status. Copy progress
and its private on-device log directory are recorded. An ambiguous install/copy
is never automatically replayed.

Verified images already on the device skip SFTP upload and need no executor copy. HTTPS
cache downloads require SHA-256, verified TLS and no redirects or embedded credentials. A
download is limited to 30 GiB/two hours and committed atomically. SFTP uses a temporary
remote filename and verifies it before rename; a cancelled, dropped or corrupt upload
removes that file. `result.transfer_progress` reports the image, bytes and percentage.
Installer cleanup never deletes boot volumes.

### Preloading images

`stage_only: true` copies the images to `/shared/images` ahead of the change window,
the same flag the PAN-OS, EOS, IOS XE and 2960-X jobs use:

```json
{"name": "Preload-F5", "defaults": {"stage_only": true, "images": [
  {"name": "BIGIP-17.5.1.10-0.0.35.iso", "sha256": "REPLACE_WITH_SHA256", "version": "17.5.1.10", "build": "0.0.35"}]},
 "waves": [{"wave": 1, "upgrade_at_a_time": 20, "ips": ["192.0.2.10", "192.0.2.11"]}]}
```

A preload reads only the running version, volume, hardware model and free space. It
takes no snapshot, UCS or traffic baseline, checks no HA health and reserves only the
unit itself, so both members of a pair can preload in the same wave. If
`allowed_source_versions` or `approved_models` are set, they are enforced. Each image is
skipped if it is already there with the right SHA-256; otherwise the job checks space
(`minimum_free_bytes`, optionally `clean_old_images`), uploads, verifies the SHA-256 on the
device, renames the file and waits for the BIG-IP software catalog to verify its
signature, version and build. A preload never ends `recovery_required`: an upload writes
only a hidden partial file, which is removed on failure or cancellation. The later
upgrade job finds the images in place, verifies them and skips the upload, even on an
executor that does not hold the image. `stage_only` cannot be combined with install,
reboot, drain, UCS, `images_on_device`, admin password or WAF options.

Lab-verified on BIG-IP VE 17.5 (`tests/lab/f5_preload.py`): the checks and in-place
verification on a standalone unit and an HA standby; a 3.36 GB upload from the
executor host in about three minutes with live progress, SHA-256 and catalog
verification; cancellation mid-upload ending `cancelled` with no partial file left; and
the free-space check failing before any upload.

### Verify and enforce the local admin password

Enable this step by adding `admin_password` to an upgrade request, or to batch
`defaults`. Existing requests that omit this field keep their existing behavior.
Create the expected password profile first through
`PUT /api/v1/credentials/f5-admin-standard`:

```json
{
  "kind": "f5_admin",
  "password": "REPLACE_WITH_EXPECTED_PASSWORD",
  "targets": ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
}
```

This credential is encrypted in the local vault. It is separate from SSH login
profiles and is never tried as a connection credential. Provision or update it
using the existing Ansible credential PUT task with `no_log:true`.

Add the following to your upgrade payload:

```json
{
  "admin_password": {
    "credential_profile": "f5-admin-standard",
    "remediate": true,
    "before": true,
    "after": true
  }
}
```

`remediate`, `before`, and `after` all default to true. Set `remediate:false` for
verification only. At least one stage must be enabled. With `admin_password:{}`,
the highest-priority eligible `f5_admin` profile defines the expected password.
The selected profile ID stays fixed for the job; each check records its current
revision, so an intentional credential update is visible. `targets` restricts
selection to the requested device's inventory ID or address. The expected
password itself is never accepted in an upgrade job payload.

Before an upgrade, check the local `admin` password after device prechecks and
before backup/install/draining. After an upgrade, check again after validation,
traffic restoration and any HA sync. No-reboot jobs check the current runtime
before and after their requested work. Each check reads the local account hash
through SSH and compares it on the worker. A matching password causes no write.
For a confirmed mismatch, set the expected password through tmsh stdin, save the
configuration, then read back and verify. This avoids process-argument exposure
and does not require enabling SSH access for the admin account.

The SSH account must be permitted to view and modify local user accounts.
If the worker logs in as `admin`, keep its separate SSH login profile aligned
with the expected password so it can reconnect after a reset or reboot.
Supported hashes are SHA-256 Crypt (`$5$`) and SHA-512 Crypt (`$6$`), up to one
million rounds. Missing profiles/accounts, inaccessible hashes and unsupported
formats open a `needs_review` gate without a blind reset. A mismatch remaining
after reset also opens a gate. An interrupted password write or save requires
recovery inspection and is never automatically replayed.

The local admin account is synchronized HA configuration, so a reset leaves the
pair `Changes Pending`. When both members run the same version/build and the
pair was in sync before the reset, the job syncs from the reset member and waits
for `In Sync` before failover or completion. Otherwise the check records
`config_sync` as deferred (mixed versions; the post-upgrade sync carries it) or
skipped (other changes were already pending).

Poll the normal job endpoint. `result.admin_password` includes account, selected
profile, and a chronological `checks` list with stage, timestamp, profile revision,
`status`, `initial_match`, `reset_attempted` and `remediated`. Statuses include `matched`, `mismatch`,
`unavailable`, `unverifiable`, and in-progress `checking` / `remediating`. Passwords
and hashes are excluded from results and events. A successful reset has
`status:matched`, `initial_match:false`, `reset_attempted:true`, and
`remediated:true`. A reset attempt that cannot be verified never reports
`remediated:true`.

Gates are named `admin_password_before` and `admin_password_after`. Manually
completing the job accepts the mismatch and finishes the remaining steps without
repeating install, reboot, restoration or sync; the mismatch remains visible in the
report and the job ends `manually_completed`. This verifies the configured
local password; lockout, expiry and GUI/SSH login availability are separate checks.

F5 command reference: [auth user](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/auth/auth_user.html).

### Drain and HA behavior

Standalone draining disables **virtual addresses**, never virtual servers. It
records original enabled states and changes only enabled addresses. Choose a
remaining count or `reduction_percent` (not both) in `standalone_drain`.
A 90% reduction from 1,000 connections means 100 remaining. Counts sum clientside
virtual-server connections; they are not a complete system connection-table count.

Long-lived connections may never reach that target. Add `plateau_percent` to also
treat the unit as drained once connections fall by less than that percent over one
`plateau_window_seconds` window (default 60). With `plateau_percent: 5`, 400
connections that are still 390 a minute later count as drained. Whichever rule is
met first ends the drain, and `result.drain.reason` records `threshold`, `plateau`
or `timeout`. Rising traffic is never a plateau. The flat field is
`drain_plateau_percent` with `drain_plateau_window`.

The flat fields `drain`, `drain_connections`, `drain_percent`, `drain_timeout`, and
`reboot_on_drain_timeout` remain supported. Their default timeout is 300 seconds;
`standalone_drain.timeout_seconds` defaults to 600. With no threshold, drain to zero.
Draining requires reboot. Timeout restores addresses and stops unless forced
reboot on timeout was explicitly selected.

Disabled states are saved and copied into the target so traffic stays drained
through reboot and validation. After the reboot the job checks that every drained
address booted disabled. One that booted enabled, or is missing, is disabled again
and the job stops as `recovery_required` before validation. After successful or
manually accepted validation, restore only addresses disabled by this job, save,
collect the final snapshot, then run the ASM request check below.
Before reboot, cancellation/error attempts restoration. Uncertain boots retain
recovery state and reservations instead of issuing blind cleanup.

HA discovery verifies a two-member sync-failover pair through both members and
locks the cluster plus both management endpoints across workers and batches.
Only submitted members are upgraded. The current active member may run first:
verify healthy peer/traffic ownership, explicitly fail over to it, confirm the
handoff, then reboot. HA jobs **do not disable shared virtual addresses**.
Before upgrading the second member, verify that the upgraded peer has completed
validation and can carry traffic. Mixed-version handoffs need that saved peer
validation; a manually completed peer counts only if its post-upgrade validation passed. Sync is deferred while versions/builds differ; when equal, use the
active member as the sync source and verify completion. The sync covers every
pending group that holds exactly the pair, including ASM's `datasync-global-dg`;
auto-sync groups and device trust sync themselves. Upgrading the members one at a
time leaves a "possible change conflict", which an incremental sync never clears,
so a group reporting one gets `force-full-load-push` from the active member. The
job then lists those groups in `result.config_sync_forced` and completes with
warnings. Unknown topology, active-active groups, unhealthy peers and changing
ownership stop the operation.

Within each wave, devices are claimed in submitted order when eligible, up to
`upgrade_at_a_time`; a reserved pair cannot overlap. A later wave starts only
after every previous item is `succeeded`, `completed_with_warnings` or
`manually_completed`. A validation pause frees a worker slot but retains device
and HA reservations. This permits unrelated devices to progress.

### Validation and manual control

Pre/post reports include WAF policy counts, names and attributes; ASM readiness;
up/total and per-object state for virtual servers, pools, nodes and virtual IPs;
pool active members; VLANs, self IPs, routes, management routes/IPs, provisioning,
interfaces, trunks, iRule names and certificate expiry fields. Collection gaps
are explicit. Dynamic `_auto` nodes are excluded from stable inventory comparisons.

WAF policies are read with tmsh and every policy type counts, including parent
policies, which have no active state (over REST they also lack `enforcementMode`).
Only the count blocks: a unit with fewer or more policies after the upgrade fails
validation, and an HA peer must hold the same number. Names, `active` and
`policy-type` are compared and reported as noncritical findings.

Object deltas are reported individually. Minor monitor or inventory differences
are **warnings by default**, so a few nodes going down cannot trap the wave.
ASM readiness, the WAF policy count, boot identity/version and HA health are
blocking checks. Validation
has bounded settling/retries. `on_timeout` chooses `needs_review` (default) or
`fail`. Strict environments may select `noncritical_differences: require_review`
and set `ltm_min_unchanged_percent`/`waf_min_unchanged_percent`; both default to 100.
Other configuration changes still require review in strict mode. Two consecutive
acceptable samples are the default; a zero-second validation window takes one.
No-reboot jobs validate the current runtime, not the staged software.

Tolerated differences are still reported. Every completed job that validated a
unit ends with `result.ltm_report`, comparing the pre-upgrade snapshot with the
final one taken after traffic is restored. For each of `virtual_servers`, `pools`,
`nodes` and `virtual_ips` it gives up/total before and after, `unchanged_percent`,
and one entry per object whose state differs:

```json
{"object": "/Common/app-pool", "change": "went down",
 "before": "available/enabled (2 active members)", "after": "offline/enabled (0 active members)"}
```

`change` is `went down`, `came up`, `changed`, `added` or `removed`. Connection
counts are not states and never appear. The `ltm_report` job event carries the
number of changes per category.

A waiting job exposes a gate with `id`, `revision`, `phase` and `findings`, and
ends `needs_review` until an operator acts on it.

### Operator actions

Every job an operator needs to step in on (queued, running, held at a validation
gate, or in `recovery_required`) takes the same three actions, and nothing else:

```http
POST /api/v1/jobs/JOB_ID/complete
POST /api/v1/jobs/JOB_ID/fail
Content-Type: application/json

{"operator":"jason","reason":"Validated application traffic manually"}

POST /api/v1/jobs/JOB_ID/cancel        (body optional)
```

| Action | Held at a validation gate | Running | Queued or in recovery |
| --- | --- | --- | --- |
| **Manually complete** | Accepts the findings and finishes the remaining steps (restore traffic, save the configuration, sync); any later gate is accepted the same way. Never reinstalls or reboots. Ends `manually_completed`. | Stops at the next safe point; ends `manually_completed`. | Ends `manually_completed` now. |
| **Manually fail** | Ends `failed` now; the device is left as it is (traffic stays drained). | Stops at the next safe point; ends `failed`. | Ends `failed` now. |
| **Cancel** | Ends `cancelled` now; the device is left as it is. | Stops at the next safe point; ends `cancelled`, or stays `recovery_required` and held if stopping left the device mid-change (after a reboot, say): then complete or fail it. | Ends `cancelled` now. |

Every action except that held cancel releases the device and its HA reservations, records
`result.operator_action` (`action`, `operator`, `reason`, `status_before`, `at`) and
an `operator_action` event, and sends the job's webhook and email report.
`complete` also closes out a `failed`, `cancelled` or `expired` job so its batch wave
can continue. A job that already succeeded refuses all three (`409`), and `cancel`
refuses a job that has already finished. Repeating the action that is already under
way changes nothing. The audit keeps the findings and the reason; manual completion
is not a fake pass.

Running workers stop only at safe checkpoints: transfers can stop; install/cpcfg
must finish; drains restore before reboot; a requested reboot must reconnect and
verify first. A validated upgrade in its stabilization hold keeps its result when
cancelled. Killing a worker never means a remote command stopped. Missing heartbeats
fence SSH/HTTP/F5 jobs as `recovery_required`; there is no automatic replay.
`SIGTERM` gracefully finishes the current job.

Before acting on a `recovery_required` job, stop the owning worker and inspect any
in-flight device commands, boot state and saved drain state: the action records
your reason, it does not check the device.

The same three actions close a whole batch:

```http
POST /api/v1/upgrade-batches/BATCH_ID/complete    {"operator":"jason","reason":"..."}
POST /api/v1/upgrade-batches/BATCH_ID/fail        {"operator":"jason","reason":"..."}
POST /api/v1/upgrade-batches/BATCH_ID/cancel      (body optional)
```

Every job in the batch that has started and not finished (running, held at a gate,
in recovery, or queued again after starting) gets the action; jobs that have not
started are cancelled and never run; finished jobs are left as they are. The batch
records `closed` (`action`, `operator`, `reason`, `at`) and reports `closing` while a
job it resumed or is stopping finishes, then `manually_completed`, `failed` or
`cancelled`. Repeating the same batch action is harmless; a different one is refused
(`409`). The console's job and batch panels have the same three buttons.

Releases before 0.40.0 had `validation-decisions` (accept or retry), `mark-done`
and `resolve`. They are gone: use `complete` for accept or mark-done, `fail` or
`complete` for resolve, and a new job instead of retry.

Every reboot job then proves the upgraded ASM is inspecting traffic: it needs one
ASM request logged after the verified reboot, by the unit's own clock. It runs after
the drained addresses are restored, so the restored traffic can produce that log.
Units without ASM provisioned, units without WAF policies and standby units skip
it, and `result.waf_request_check` records the reason. Set
`validation_policy.waf_request_check: false` to turn it off, or `true` to require it
(which then requires `reboot`).

The check runs, over SSH, a read of the unit's local iControl REST port:
`curl -sf -u admin: http://localhost:8100/mgmt/tm/asm/events/requests` with
`$select=id,requestDatetime`, newest first. No credentials leave the executor, and
only the request ID and timestamp are kept. An inventory `waf_request_command` can
replace it; it must print `{"id":"request-id","timestamp":"2026-10-28T12:00:00Z"}`
or the same REST collection. The virtual servers need a security logging profile
with local storage that logs the traffic, such as "Log all requests"; a profile that
logs only illegal requests may never log a normal request. Without a new log entry
within `validation_timeout`, `on_timeout` opens the review gate (default) or fails.

### Rollback

The original active volume/version/build is saved before mutation. Submit `{}`
to `/jobs/{id}/rollback` with its own idempotency key. The linked job checks that
the device still runs the upgrade target and the original volume is intact,
performs a healthy HA handoff when needed (if only this member was upgraded, the
peer must run the recorded rollback version/build), reboots to the original volume,
restores tracked drain state and validates. An uncertain source job holding a
reservation requires `{"worker_stopped":true}`; ownership transfers atomically
to the rollback job. A staged-only job must actually boot its target first.

Rollback does not import UCS, recreate deleted partitions, or automatically
carry later configuration changes back. Keep database, backups and keyring as a
recovery set. Back up SQLite with its online backup API, or stop all processes
before copying its database/WAL files. No automatic purge removes rollback history.

## Old image cleanup (`clean_old_images`)

Every upgrade type that can delete old software images uses the same request flag,
`clean_old_images`, in single jobs and in batch `defaults` or `overrides`. The image a
device runs is never deleted.

| Platform | Default | What `clean_old_images: true` deletes |
| --- | --- | --- |
| F5 BIG-IP | false | Catalogued old installers, only when the image filesystem is short of space; never the requested images or the base image a requested hotfix needs |
| Cisco IOS XE | true | `install remove inactive` (inactive packages and unused `.bin` files) before the copy, when inactive packages exist or flash is short. False refuses an upgrade while inactive packages exist |
| PAN-OS | false | Every downloaded image except the running one, its feature release's base image, the target's base image and the images the job stages; before staging, and on a member already on the target too |

Before 0.32.0 the F5 flag was `cleanup_images` and the IOS XE flag `remove_inactive`. Those
names are now refused (HTTP 422); jobs already saved under them are renamed when the
service starts, so queued, scheduled and held jobs still run as submitted.

Arista EOS, Cisco 2960-X, FortiGate and Opengear upgrades do not delete old images yet;
they take the same flag name when they do.

## Stabilization wait (`stabilization_seconds`)

Every upgrade type takes `stabilization_seconds` (default 120, 0 to 7200), in single
jobs and in batch `defaults` or `overrides`. Once an upgrade has passed validation, the
job waits that long before it completes, so routing, HA and sessions can settle before
the next device is touched. The job stays `running` and keeps its device locks while it
waits, so a batch's next device does not start until the wait ends; the activity board
shows it as `Running: stabilization`, and `result.stabilization.ends_at` says when it
ends. Webhooks and emails follow the job's completion, after the wait.

- `0` skips the wait.
- Preloads (`stage_only`) and devices already on the target do not wait; neither does
  an F5 job that does not reboot (an install alone only fills a spare volume).
- A PAN-OS HA pair also waits this long between its two members, after the first member
  passes validation and before the second is suspended.
- Cancelling a job during its final wait ends the wait early; the job keeps its outcome
  (`result.stabilization.cut_short`), and the batch's next device can start. To stop a
  batch, cancel its queued jobs.
- The wait holds a worker, so size the upgrade pool for it like any other part of a job.

`result.stabilization` records `seconds`, `ends_at` and `completed_at`, and the plan
endpoints end with a `stabilization_wait` step when the job will wait. This is separate
from `validation_policy.settling_seconds`, which waits after a reboot and before
validation.

## PAN-OS upgrades through Panorama

Every firewall operation is a Panorama XML API request with `target=<firewall
serial>`, except the tech support file: Panorama cannot export it for a managed
firewall, so it is downloaded from the firewall's own management API (see
`tech_support` below). With `tech_support: false` the remote needs HTTPS to
Panorama only. By default, software is
**pushed from Panorama's software repository** ("Panorama > Device Deployment >
Software"), so firewalls need no internet access: `request batch software upload
file <PanOS_<family>-<version>> devices <serial>`. The platform family comes from
Panorama's device list (`PanOS_3200-11.1.6-h3`, `PanOS_vm-11.1.6-h3`); override it
with `software_family`. A file missing from the repository is downloaded by
Panorama (`request batch software download file`) unless `panorama_download` is
false; an offline Panorama can use files uploaded to it manually. Concurrent jobs
that need the same file wait for one shared repository download. With
`software_source: update_server`, each firewall instead downloads from its own
update server (`request system software download`). Installation always runs on
the firewall (`request system software install version`) after it reports the
image as downloaded.

Provision the Panorama HTTP target and its API key profile as described under
[Generic SSH and HTTP jobs](#generic-ssh-and-http-jobs) (`scheme:header`,
`header:X-PAN-KEY`, read-only `type=version` probe). The key's Panorama admin role
needs operational, configuration, commit and export requests for the managed
firewalls, plus Panorama's batch software requests. Then send this to
`/api/v1/panos/upgrade-batches`:

```json
{
  "name": "Change456",
  "start_at": "2026-11-01T02:00:00Z",
  "latest_start_at": "2026-11-01T08:00:00Z",
  "defaults": {
    "panorama": "panorama",
    "target_version": "11.1.6-h3",
    "allowed_source_versions": ["10.2.9-h1", "10.2.10-h2"],
    "approved_models": ["PA-3220", "PA-3410"],
    "validation_policy": {"on_timeout": "needs_review", "min_route_percent": 90}
  },
  "waves": [
    {"wave": 1, "upgrade_at_a_time": 2, "serials": ["007951000123456", "007951000123457"]},
    {"wave": 2, "upgrade_at_a_time": 20, "serials": ["007951000123458", "007951000123459"]}
  ],
  "overrides": {"007951000123459": {"validation_policy": {"min_session_percent": 50}}}
}
```

### Pushing images from the executor and preloading

When Panorama is far from some firewalls, the executor nearer to them can push the
image itself: `software_source: executor` uploads each `PanOS_<family>-<version>` file
from `NETOPS_IMAGE_ROOT` (or downloads it first from an HTTPS `source_url`, with the
same SHA-256 checks as F5 images) straight to the firewall's management API
(`type=import&category=software`). Listing, install and everything else still go
through Panorama. The firewall must be reachable from the executor on HTTPS, with an
API key in an `http` credential profile whose `targets` name the serial or address.
Certificates are verified; set `NETOPS_FIREWALL_CA_FILE` for a private CA, and use
`management_addresses` hostnames when certificates do not carry IP addresses. After an
upload the firewall must list the image with the same SHA-256. A firewall's web front
end can answer 504 on a large import that still completes (seen on PA-VM 12.1.6 at
about seven minutes), so an unconfirmed upload is confirmed from the software list.

Preload is `stage_only: true`, usually with `software_source: executor`, run as a batch
days before the maintenance window. It checks the firewall is connected, on an allowed
version and idle, then stages the base (when needed) and target images on every member
of each pair. It takes no backups and skips uncommitted-change, HA-health and traffic
gates, because staging does not touch traffic; the upgrade job enforces them later and
skips images already present with a matching checksum:

```json
{
  "name": "Preload-456",
  "defaults": {
    "stage_only": true,
    "software_source": "executor",
    "target_version": "12.2.2",
    "allowed_source_versions": ["12.1.6"],
    "images": [{"name": "PanOS_vm-12.2.2", "sha256": "15cb673b4cf66c2dd8a1c5ade5892beaf522612ec7545b976abf56376d5d956c"}]
  },
  "waves": [{"wave": 1, "upgrade_at_a_time": 10, "serials": ["007951000123456", "007951000123457"]}]
}
```

### Progress

Poll `GET /api/v1/jobs/{id}` and read `result.progress`:

```json
{
  "step": "stage:007951000123456",
  "steps_completed": 3,
  "steps_total": 14,
  "percent": 21,
  "operation": {"kind": "upload", "serial": "007951000123456", "percent": 42.5,
                "file": "PanOS_vm-12.2.2", "bytes": 725614592, "total_bytes": 1707326960},
  "updated_at": "2026-11-01T02:14:09.512000+00:00"
}
```

`percent` counts completed steps against the planned total for this job, including
both members of a pair. `operation` describes what is running now, with a real
`percent` where one exists: `upload` (bytes sent by the executor), `software_upload`,
`software_download`, `panorama_download`, `install` and `commit` (the PAN-OS job's own
percentage) and `f5_drain` (connections drained towards the threshold). `reboot`
(elapsed/timeout), `validation` (consecutive passes), `tech_support`, `settle`,
`upload_confirmation`, `aws_drain` (seconds left and sessions), `aws_restore` (targets
healthy again) and `aws_balance_wait` carry status fields instead. The same operations appear as
`progress` events in `GET /api/v1/jobs/{id}/events`, written at most every five
seconds or when the whole percent changes, alongside every step's own events.

A batch holds up to 1,000 serials. Wave barriers, start windows, `defaults`,
`overrides` and idempotency behave exactly as for F5 batches; poll
`/api/v1/upgrade-batches/{id}` (`kind: panos_upgrade`). Put a small canary wave
first. A failed or `needs_review` item stops later waves but not its own wave.
For one firewall, send the defaults plus `"serial"` to `/api/v1/panos/jobs`.

**An HA pair is one unit of work.** The job for either member upgrades both, one at
a time, and reserves both. When the batch also lists the peer, the peer's item runs
afterwards, finds the pair on the target and only validates. A job holds a worker
while it waits for backups, transfers, installs and reboots, so give the upgrade pool
at least as many workers as the largest `upgrade_at_a_time` (`executor_workers.upgrade`
or `NETOPS_UPGRADE_WORKERS`); priority workers take upgrades only when the priority
queue is empty.

| Option | Behavior/default |
| --- | --- |
| `target_version` | Version to install, such as `11.1.6-h3` |
| `allowed_source_versions` | Required exact running-version allowlist; members already on the target only validate |
| `software_source` | `panorama` (default), `executor` or `update_server` |
| `images` | For `executor`: `{name, sha256, source_url?}` per `PanOS_<family>-<version>` file, any families |
| `management_addresses` | For `executor`: firewall management address per serial; default Panorama's `ip-address` |
| `firewall_credential_profiles` | For `executor`: HTTP API key profiles for the firewalls; default profiles whose `targets` match the serial or address |
| `panorama_download` | Default true: Panorama downloads a missing file into its repository |
| `software_family` | Override the family used in Panorama filenames |
| `download_versions` | Extra versions to stage, not install, such as intermediate base images for a skip-version upgrade |
| `auto_base_image` | Default true: when changing feature release, first stage the lowest release of the target's feature release that the source offers below the target (base releases are not always `X.Y.0`); without one, install the target directly |
| `approved_models` | Optional model allowlist matching `show system info` |
| `stage_only` | Preload: stage images only, ahead of the window; no backups, install, reboot or traffic/HA-health gates. A later full job reuses the staged images |
| `clean_old_images` | Default false. Delete downloaded PAN-OS images each member no longer needs, through Panorama (`delete software version`), just before new images are staged, which also frees the space for them. Kept: the running image and its feature release's base image, so the firewall can go back; the target's base image; and every image the job stages. A member already on the target is cleaned the same way, so `stage_only` with the version firewalls already run is a cleanup on its own. `result.members.<serial>.image_cleanup` lists `kept` (with the reason), `deleted` and `not_deleted`; a delete PAN-OS refuses, or a firewall that lists no software, completes the job with warnings and never stops the upgrade. The same flag name is used for every platform that cleans images |
| `config_backup`, `tech_support` | Default true: save each member's running configuration XML and a tech support file under `NETOPS_BACKUP_ROOT` (`backup_directory`, default `panos/<serial>`). The tech support file comes from each firewall directly: the executor needs HTTPS to its management address (Panorama's `ip-address`, or `management_addresses`) and an HTTP credential profile for it (`firewall_credential_profiles`, or a profile whose `targets` name its serial or address). This is checked before any change; set `tech_support: false` when only Panorama is reachable, or `tech_support_best_effort` to try it anyway |
| `tech_support_best_effort` | Default false. Try to save the tech support file, but carry on with the upgrade if it cannot be collected (including a firewall the executor cannot reach directly): `result.tech_support_skipped` says why for each firewall, and the job completes with warnings. With false, a failed collection fails the job before any change |
| `ha_policy.upgrade_order` | `standby_first` (default) or `active_first` |
| `ha_policy.after_reboot` | `validate_in_service` (default): validate a member its reboot returned to service where it is, and suspend it only if validation fails; `suspend_until_validated` suspends it again first |
| `ha_policy.disable_preemption` | Default true: disable preemption and commit before the first suspend, then restore and commit after both members validate; false leaves preemption alone |
| `ha_policy.failback` | Default true: return traffic to the other member when the member left carrying it fails validation |
| `ha_policy.require_running_sync` | Default true: same-version pairs must report running configuration synchronized |
| `job_wait_timeout` | Wait for running firewall jobs before starting; default 600 seconds |
| `tech_support_timeout`, `commit_timeout` | Defaults 1800 and 900 seconds |
| `download_timeout`, `install_timeout` | Per transfer or install job; default 3600 seconds each |
| `reboot_timeout` | Verified reboot window; default 2700, maximum 7200 seconds |
| `validation_timeout` | Bounded window for each validation step; default 900 seconds |

Steps, in order:

1. **Discover and reserve.** Panorama's `show devices all` must list the firewall as
   connected. The HA peer comes from Panorama's `ha/peer/serial`.
2. **Prechecks for every member** (failure here changes nothing): serial,
   `operational-mode normal`, allowed source version, approved model, chassis ready,
   no running firewall jobs, no uncommitted local changes (`check pending-changes`),
   connected to Panorama. HA pairs must be active/passive (one active, one passive)
   or active/active (both active), with peer connections up and running
   configuration synchronized when both run the same version.
3. **Baseline:** hardware interface link states, legacy routing-table routes, BGP
   peer states, IPsec tunnel states, active session count and ARP count. An
   active/passive pair has one baseline from its active member; active/active
   members and standalone firewalls each have their own. A command that fails, such
   as routes with the Advanced Routing Engine, is recorded as a gap and never compared.
4. **Backups** of each member to be upgraded: running configuration through
   Panorama, and the tech support file (`type=export&category=tech-support`) from
   the firewall's own API, since Panorama cannot export it. Download them with
   `GET /api/v1/jobs/{id}/artifacts/{name}`.
5. **Stage** every required image on each member to be upgraded. With
   `clean_old_images`, images the member no longer needs are deleted first (see the
   table above), and the listing is read again to confirm each delete.
6. **Disable preemption** (`ha_policy.disable_preemption`, default true). Members
   whose HA state reports preemptive `yes` get `preemptive no` in their local HA
   election settings, committed and read back. With the flag false, preemption is
   left alone; a suspended member never preempts, but a higher-priority member can
   take traffic back as soon as it is made functional.
7. **Upgrade each member in order.** `standby_first` takes the passive member
   (active-secondary in active/active) first:
   1. Suspend it. Suspending a member that carries traffic is a **handoff**: the
      peer must then pass traffic validation against the baseline while carrying
      everything. A member is never suspended unless its peer is functional.
   2. Install, then reboot. A new boot is verified by the target version and an
      uptime shorter than the time since the restart request. PAN-OS 12.1.6 brings a
      suspended member back into service when it reboots (seen in the lab: it returned
      passive). With `ha_policy.after_reboot: validate_in_service` (default) it is
      validated where it is: a passive member carries no traffic and stays available
      for failover, while an active/active member carries traffic during validation.
      `suspend_until_validated` suspends it again as soon as its HA state settles.
   3. **System validation**: target version, chassis ready,
      latest auto-commit finished `OK`, connected to Panorama on the target. Content
      version changes are reported. A member that fails it is suspended (when its peer
      is functional) before the review gate or failure.
   4. Make it functional (`request high-availability state functional`), then
      validate the pair: every member functional with its peer connection up, one
      active member (active/passive) or every functional member active
      (active/active), and traffic on each active member against its baseline.

   In an active/passive pair this means: upgrade the standby, validate it, fail
   over to it by suspending the active, validate the upgraded member carrying
   traffic, then upgrade the former active.
8. **Restore preemption** where this job disabled it, commit, and run a final pair
   validation, which also requires synchronized running configuration.

Traffic validation: with `restore_required` (default), every baseline interface
that was up, BGP peer that was Established and IPsec tunnel that was active must
recover. Routes must stay at `min_route_percent` (default 90) of the baseline.
Session and ARP counts fail only an explicit `min_session_percent`/`min_arp_percent`.
Other differences (added/removed routes, state changes) are warnings. Samples run
every `sample_interval_seconds` (15), after `settling_seconds` (60) following a
reboot, and need `consecutive_passes` (2) clean samples. On timeout, `on_timeout`
selects `needs_review` (default) or `fail`; `noncritical_differences:
require_review` also gates on warnings.

**Failback.** If the member left carrying traffic after a handoff fails
validation, the job makes the suspended member functional again and suspends the
failing one before it stops. In the standby-first order that returns traffic to the
original active member on its original software, with the upgraded member
suspended for inspection.

Review gates are named after the step (`handoff:<serial>`,
`validate_system:<serial>`, `validate_traffic:<serial>`, `validate_final`,
`validate_current`). Manually completing the job accepts the findings and resumes
after the completed steps; it never repeats a backup, transfer, install or reboot.

Failures before any install, and installs the firewall reports as failed, end as
`failed` and release the reservations: suspended members return to service and
preemption is restored first. An install with an unknown outcome, a staged image or
a reboot that did not pass validation ends as `recovery_required`. Both HA
reservations stay held, preemption stays disabled, and an upgraded but unvalidated
member that failed validation is left suspended so its peer keeps carrying traffic. A
failure while waiting for the new boot leaves whatever HA state the member booted
into. Inspect the
firewalls, make them functional and restore preemption manually if appropriate,
then manually complete or fail the job. Cancellation during prechecks, backups or staging is clean.
An install is never interrupted; cancellation is honored after it finishes. Results
contain per-member `members` (role, source, software, install, boot, validation),
`upgrade_plan`, `completed_steps`, `preemption`, `artifacts`, `pre_validation`,
`post_validation`, `validation_findings` and `validated_version`.

### Draining a related F5

Where a standalone firewall has a 1:1 related F5 whose virtual addresses keep an
upstream load balancer (such as a GCP internal load balancer) sending traffic through
the firewall, add `f5_drain`. Disabling those addresses fails the load balancer's
health checks, so traffic moves off this firewall before it is upgraded:

```json
{
  "defaults": {
    "target_version": "11.1.6-h3",
    "allowed_source_versions": ["10.2.9-h1"],
    "f5_drain": {"remaining_connections": 50, "timeout_seconds": 900}
  },
  "overrides": {
    "007951000123456": {"f5_drain": {"device": "192.0.2.51"}},
    "007951000123457": {"f5_drain": {"device": "192.0.2.52", "addresses": ["/Common/10.1.1.10"]}}
  }
}
```

PAN-OS batch overrides merge into nested defaults, so a per-serial F5 address keeps the
shared thresholds. `device` is an F5 inventory ID or management IP reached over SSH
with the usual encrypted SSH profiles (`credential_profiles` optional). The drain
reuses the F5 upgrade job's logic and reserves the same F5 keys as F5 upgrade, SSH and
HTTP jobs, so none can overlap it.

| `f5_drain` option | Behavior/default |
| --- | --- |
| `device` | Required: the related F5 |
| `addresses` | Virtual addresses to drain, such as `/Common/10.1.1.10`; default every enabled address |
| `remaining_connections` or `reduction_percent` | Drain target from F5 clientside virtual-server connections; neither means zero |
| `plateau_percent`, `plateau_window_seconds` | Also drained once connections fall less than this percent over one window; window default 60 seconds |
| `timeout_seconds` | Default 600 |
| `proceed_on_timeout` | Default false: restore the addresses and stop; true upgrades anyway |

Prechecks also require the F5 to be standalone and active, with no automatic config
sync, and every listed address to exist. After backups and staging, the job disables
the enabled addresses (recording each before the command) and waits for connections
to reach the threshold. It then installs, reboots and validates the firewall; session
and ARP thresholds are skipped while drained. Next it re-enables only the addresses it
disabled, saves the F5 configuration, reads the states back, and runs
`validate_restored` with all thresholds. A failure before the install restores the F5.
An upgraded firewall that has not passed validation leaves the F5 drained, so no
traffic reaches it, and ends `recovery_required` or at a review gate; manually
completing the job at the gate continues to the restore. `result.f5_drain` records the original
address states, changed addresses, connection counts, threshold, timeout and restore.
HA pairs move traffic with failover instead, so `f5_drain` is refused for them.

### Draining Amazon load balancers (`aws_drain`)

Where a standalone firewall is a target of AWS load balancers (Gateway, Network or
Application Load Balancer target groups), add `aws_drain` and send temporary AWS
credentials with the job. The job finds every target group the firewall is in,
deregisters it before the install, and registers it again after it has validated:

```json
{
  "serial": "007951000123456",
  "target_version": "11.1.6-h3",
  "allowed_source_versions": ["10.2.9-h1"],
  "aws_drain": {
    "regions": ["us-east-1"],
    "drain_seconds": 300,
    "balance_wait_seconds": 600,
    "session_tolerance_percent": 25
  },
  "aws_credentials": {
    "access_key_id": "ASIA...",
    "secret_access_key": "...",
    "session_token": "...",
    "expiration": "2026-12-02T18:30:00Z"
  }
}
```

`aws_credentials` takes the output of `aws sts assume-role` (or SSO / Identity Center
role credentials). A session token is required: only temporary credentials are
accepted. They are encrypted with `config/credentials.key` apart from the job's public
request, the same way as rotation passwords, so the job endpoints need that key file
(409 without it). They are never stored with the request, never returned, and are
erased as soon as the job can no longer run or resume. A job at a review gate keeps
them so a manual complete can finish the restore. For a batch, send `aws_credentials` once at
the top level, never in `defaults` or `overrides` (refused): each firewall's job gets
its own encrypted copy. `POST /api/v1/panos/plan` needs no credentials, and neither
does a `stage_only` preload, which drains nothing.

The credentials must stay valid until the firewall is registered again, typically
the drain plus 20–40 minutes for the install, reboot and validation. In a batch they
must last until its last firewall is registered again. With `expiration`, the job
refuses to drain when fewer than `drain_seconds + credential_margin_seconds` remain.

How the firewall is found, read-only, in every listed region:

1. **Its addresses.** The management address (`management_addresses`, else
   Panorama's), plus the addresses on its interfaces (`show interface all`).
2. **Its EC2 instance.** The instance whose network interfaces carry those addresses.
   If they are on more than one instance (overlapping address space), the job stops
   rather than guess: set `instance_ids` or `vpc_ids`. With the instance found, every
   address on any of its interfaces counts.
3. **Its targets.** Every target group with a load balancer attached is searched. The
   firewall's targets are the instance itself in `instance` target groups, and its
   addresses in `ip` target groups of the same VPC. The same address in another VPC
   is someone else's and is never touched. A firewall with no EC2 instance (on
   premises) matches by its interface addresses only where they are registered from
   outside the VPC (Availability Zone `all`). `target_addresses` adds addresses to
   drain in any searched group.

A firewall that is in no target group fails the job before any change. The target
groups found are reserved as `aws-target-group:<arn>` keys. Two firewalls of one
target group therefore never drain at the same time, whatever `upgrade_at_a_time` is.

| `aws_drain` option | Behavior/default |
| --- | --- |
| `regions` | Required, 1–10 regions to search |
| `instance_ids`, `target_addresses` | Name the firewall's instance or extra IP targets instead of relying on discovery |
| `target_group_arns`, `load_balancer_names`, `vpc_ids` | Narrow the search |
| `drain_seconds` | Default 300: how long to wait after deregistering before the install |
| `min_healthy_remaining` | Default 1: refuse to drain when fewer other healthy targets would be left in a target group. With cross-zone load balancing off, this applies per Availability Zone of the firewall's targets. 0 skips the check |
| `healthy_timeout_seconds` | Default 600: after registering again, how long targets that were healthy before may take to be healthy |
| `balance_wait_seconds` | Default 300: after they are healthy, how long to wait before the balance check |
| `session_tolerance_percent` | Default 25: balanced when the firewall's active sessions (`show session info`) are within this percent of its count just before the drain, above or below. With 25 and 1000 sessions before, 750–1250 passes |
| `on_unbalanced` | `warn` (default) completes with warnings. `fail` ends `recovery_required`, keeping the locks so a batch stops, until an operator resolves it. The firewall stays registered either way |
| `credential_margin_seconds` | Default 1800; see above |

Sequence:

1. **Prechecks.** These run before backups and staging, and only when the firewall
   needs the upgrade. They check the credential expiry and each target group's
   remaining healthy capacity.
2. **Drain.** After staging, the job checks capacity again with fresh target health
   and records the firewall's active session count. It then deregisters each of its targets
   that is registered, recording each before the call, and waits `drain_seconds`. The
   wait reports the time left and the session count, and can be cancelled. Each
   target group's own deregistration delay still applies on the AWS side; it is
   shown in `result.aws_drain.target_groups[].deregistration_delay_seconds`.
3. **Install and validate.** Install, reboot and validation run as usual. Session and
   ARP thresholds are skipped while the firewall is drained.
4. **Register and check.** The job registers exactly the targets it deregistered,
   with the same port and, for IP targets, zone. It waits for those that were healthy
   before to be healthy again. After `balance_wait_seconds` it reads the firewall's
   active sessions three times, 10 seconds apart, and checks the median is within
   `session_tolerance_percent` of the count before the drain. It also checks that the
   targets are still healthy. A firewall with no sessions before the drain passes, with
   a note.
5. **Stabilization.** `stabilization_seconds` then holds the locks as usual.

On a failure or cancel before the install, the targets are registered again and the
job ends `failed` or `cancelled`. An upgraded firewall that has not passed validation
stays drained and ends `recovery_required` or at a review gate; manually completing
the job at the gate continues to the restore.

`result.aws_drain` records the following:

- the identity used and the instance found in each region;
- the target groups with their load balancers, cross-zone setting and targets;
- `deregistered` and `pending_restore`;
- `sessions_before_drain` and `sessions_after_drain`;
- `balance`, with the samples, the median `sessions`, `change_percent` (such as -12.5)
  and any problems.

After `recovery_required`, `pending_restore` lists each target still to register,
with its target group ARN, ID, port and zone, so it can be registered by hand.
`credential_usage` shows the AWS identity per region. HA pairs move traffic with
failover instead, so `aws_drain` is refused for them, and `aws_drain` and `f5_drain`
cannot be combined.

The executor needs HTTPS to the regional STS, EC2 and Elastic Load Balancing
endpoints (through `HTTPS_PROXY` if set). The role needs only these permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeInstances",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "elasticloadbalancing:DescribeTargetGroupAttributes",
        "elasticloadbalancing:DescribeLoadBalancerAttributes"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": ["elasticloadbalancing:DeregisterTargets", "elasticloadbalancing:RegisterTargets"],
      "Resource": "arn:aws:elasticloadbalancing:*:*:targetgroup/*"
    }
  ]
}
```

Scope the second statement to the firewalls' target groups where you can.

#### Checking beforehand (read-only)

`POST /api/v1/panos/aws-drain/check` runs the AWS side of an `aws_drain` upgrade up
to the point of change, then stops. Run it the day before a window to prove the
credentials, the network path to AWS and the describe permissions. It also shows what
the upgrade would take out of service:

```json
{
  "serial": "007951000123456",
  "panorama": "panorama",
  "aws_drain": {"regions": ["us-east-1"], "drain_seconds": 300},
  "aws_credentials": {"access_key_id": "ASIA...", "secret_access_key": "...", "session_token": "...", "expiration": "..."}
}
```

It takes the same `serial`, `panorama`, `management_addresses`, `aws_drain` and
`aws_credentials` as an upgrade. Upgrade-only fields such as `target_version` are
refused. The job (kind `panos_aws_check`, priority queue) reads and checks the
following:

- that Panorama manages the firewall and it is connected;
- the AWS identity per region;
- the instance found;
- every target group and target the upgrade would deregister;
- the capacity check;
- how long the credentials have left;
- whether the firewall is in an HA pair.

`result.aws_check` holds:

- `ready`;
- every `problems` entry, collected rather than stopping at the first;
- `credentials` (`expires_in_seconds` against `needed_seconds`);
- `would_deregister`, the targets per target group with their load balancers,
  cross-zone setting and other healthy targets.

`succeeded` means ready and `completed_with_warnings` means problems were found. A
check fails outright only when it cannot finish: credentials rejected, AWS
unreachable, a describe permission missing, or a firewall in no target group.

It changes nothing on AWS, the firewall or Panorama. It also never waits for an upgrade
of the firewall. The credentials are encrypted for the job and erased when it
finishes, as for an upgrade. Because it never deregisters anything, it cannot prove
the `DeregisterTargets` and `RegisterTargets` permissions (`result.aws_check.not_checked`).

Preemption is restored by setting the original value locally. If HA election
settings come from a Panorama template, this leaves a local override equal to the
template value. Mixed-version pairs may not synchronize sessions across a
feature-release difference, so a handoff can drop sessions.

### Tech support file on its own

`POST /api/v1/panos/tech-support/jobs` collects one firewall's tech support file without
an upgrade, for a TAC case for example. Panorama cannot export a managed firewall's tech
support file, so the job always generates it on the firewall and downloads it from the
firewall's own management API:

```json
{"serial": "007951000123456", "address": "192.0.2.60", "backup_directory": "tac/case-0123"}
```

1. **Find the firewall.** `address` is its management hostname or IP. Without it, the job
   asks Panorama (`panorama`, default `panorama`) for the `ip-address` it reports for the
   serial; with it, Panorama is not contacted at all.
2. **Connect directly and check the serial.** `show system info` on the firewall must
   report the requested serial, so a wrong address fails before anything is generated.
   The firewall's API key comes from `firewall_credential_profiles`, or a profile whose
   `targets` name the serial or address; TLS is pinned as for upgrades.
3. **Generate and download.** `type=export&category=tech-support` starts the file on the
   firewall; the job polls it (`tech_support_timeout`, default 1800 seconds) and streams it
   to `NETOPS_BACKUP_ROOT/<backup_directory or panos/<serial>>/<job>-<serial>-techsupport.tgz`.
   A failed or cancelled collection keeps no partial file.

`result.tech_support` gives the file's `name`, `bytes`, `sha256` and `download` path
(`GET /api/v1/jobs/{id}/artifacts/{name}`); `result.firewall` records the address used
and the firewall's hostname, model and version. The job changes nothing, runs in the
`priority` queue and holds `panos:<serial>`, so it waits for an upgrade of that firewall
or its HA pair to finish. A lost worker fails it and frees the firewall instead of
leaving it held for recovery.

## Arista EOS upgrades

EOS jobs run over the same audited SSH session as `arista_eos` SSH jobs (encrypted SSH
profiles, `known_hosts` or `NETOPS_SSH_HOST_KEYS=pin`). Reads use EOS's structured
`| json` output. The image is copied from the executor's `NETOPS_IMAGE_ROOT` (or its
HTTPS `source_url`) to `flash:` with SCP over that session, then checked on the switch
with `verify /sha512` against the executor's verified copy. The upgrade itself is EOS's
native install mode, `install source flash:<image> now reload`, which points
boot-config at the image and reloads; boot variables are never set by hand.

```json
{
  "name": "Change789",
  "defaults": {
    "target_version": "4.32.2F",
    "allowed_source_versions": ["4.30.5M", "4.31.3M"],
    "image": {"name": "EOS-4.32.2F.swi", "sha256": "REPLACE_WITH_SHA256"},
    "validation_policy": {"on_timeout": "needs_review"}
  },
  "overrides": {
    "leaf1a": {"mlag_peer": "leaf1b"},
    "leaf1b": {"mlag_peer": "leaf1a"}
  },
  "waves": [
    {"wave": 1, "upgrade_at_a_time": 1, "devices": ["leaf1a"]},
    {"wave": 2, "upgrade_at_a_time": 10, "devices": ["leaf1b", "leaf2a", "leaf3"]}
  ]
}
```

Send this to `/api/v1/eos/upgrade-batches`, or one request with `"device"` to
`/api/v1/eos/jobs`. Devices are inventory IDs or management IPs; an inventory entry must
be `arista_eos` (or untyped). Batch overrides merge into nested defaults, wave barriers
and start windows behave as for F5 batches, and `result.progress` reports steps and the
current operation, with byte percentages for the image copy.

| Option | Behavior/default |
| --- | --- |
| `target_version`, `image` | Target release and its `.swi` (`name`, `sha256` of the executor's copy, optional `sha512` and `source_url`) |
| `allowed_source_versions` | Required exact running-release allowlist; a switch already on the target and booting its image only validates |
| `approved_models` | Optional `modelName` allowlist |
| `mlag_peer` | The MLAG peer's inventory ID or IP: reserved for the whole job and checked healthy from its own side right before the reload |
| `stage_only` | Preload: copy and verify the image only; no backups, saves, MLAG gates or reload |
| `config_backup`, `tech_support` | Default true: save `show running-config` and `show tech-support` under `NETOPS_BACKUP_ROOT` (`eos/<device>`) |
| `save_config` | Default true: `write memory` when running and startup configuration differ; false stops instead |
| `minimum_free_bytes` | Flash reserve kept after the image; default 500,000,000 |
| `upload_timeout`, `install_timeout`, `reboot_timeout`, `validation_timeout` | Defaults 3600, 1800, 1800 and 900 seconds |

Steps: reserve the switch (and `mlag_peer`, with the same keys F5, SSH and EOS jobs use,
so peers never reload together; giving MLAG peers the same inventory `lock_group` also
serializes them); prechecks (allowed release and model; MLAG either disabled or active
with negotiation connected, peer link up and consistent configuration; a target already
running must also be in boot-config); baseline; backups; image copy and SHA-512 check
(skipped when the image is already on flash with the right checksum, after a free-space
check); `write memory` if needed; then, immediately before the install, a recheck that
the running configuration (normalized, ignoring EOS metadata comments), release and MLAG
health are unchanged. After `install source ... now reload` the job waits for the switch
to answer on the target release with a fresh uptime, settles (`settling_seconds`, default
120), then validates.

System validation requires the target release, the same model and system MAC, and
boot-config on the target image; unsaved or changed configuration and an unexpected
reload cause are reported as warnings. Traffic validation compares the baseline: with
`restore_required` (default), every interface that was `connected`, every LLDP neighbor
(same device and port, each neighbor on a port checked on its own), every Established BGP peer, every FULL OSPF neighbor and every
active port-channel member must recover; a switch that was in MLAG must return to
`active` with the peer link up; routes must stay at `min_route_percent` (90); MAC and ARP
counts fail only an explicit `min_mac_percent`/`min_arp_percent`. A command that cannot
be read before the upgrade is a gap and never compared. Gates, decisions and timeouts
work as for PAN-OS (`validate_system`, `validate_traffic`, `validate_current`).

Failures before the install end `failed` with nothing changed on the switch beyond a
copied image and a saved configuration. Once the install is sent, a failure ends
`recovery_required` and keeps the reservations. `result.rollback` records the previous
release and boot image, which stays on flash: recovery is
`install source flash:<previous> now reload`. EOS upgrades are tested against simulated
switches and canned EOS JSON only; lab acceptance on your EOS releases is required,
especially for the `| json` fields, SCP to `/mnt/flash` and the install reload.

## Cisco IOS XE upgrades

IOS XE jobs upgrade a Catalyst C9300 (including C9300L/C9300X), C9350, WS-C3650 or
WS-C3850 switch or stack over the same audited SSH session as `cisco_ios` SSH jobs.
The upgrade is install mode's one-shot `install add file flash:<image> activate commit`,
which copies the image to every stack member, activates it, reloads and commits. The
only boot change ever made is `boot system flash:packages.conf`, which install mode
requires.

```json
{
  "name": "Change790",
  "defaults": {
    "target_version": "17.12.6",
    "allowed_source_versions": ["17.9.5", "17.12.4"],
    "image": {"name": "cat9k_iosxe.17.12.06.SPA.bin", "sha256": "REPLACE_WITH_SHA256",
              "sha512": "CISCO_PUBLISHED_SHA512"},
    "config_policy": {"removed": "warn"},
    "validation_policy": {"on_timeout": "needs_review"}
  },
  "overrides": {"idf1-a": {"peers": ["idf1-b"]}},
  "waves": [
    {"wave": 1, "upgrade_at_a_time": 1, "devices": ["idf1-a"]},
    {"wave": 2, "upgrade_at_a_time": 20, "devices": ["idf1-b", "idf2", "idf3"]}
  ]
}
```

Send this to `/api/v1/iosxe/upgrade-batches`, or one request with `"device"` to
`/api/v1/iosxe/jobs`. Devices are inventory IDs or management IPs; an inventory entry
must be `cisco_ios` (or untyped). Use one batch per platform family, because each
family has its own image package.

| Option | Behavior/default |
| --- | --- |
| `target_version`, `image` | Target release (`17.12.6` and `17.12.06` are equal) and its `.bin`: `name` (its release must match the target), `sha256` of the executor's copy, optional Cisco-published `sha512` or `md5`, `verify` (`sha512` default, or `md5`), HTTPS `source_url` for the executor and `device_url` for the switch |
| `allowed_source_versions` | Required running-release allowlist; a stack already on the target in INSTALL mode only validates |
| `approved_models` | Optional exact `show version` model allowlist (3650/3850 `show version` omits the -L/-S/-E license suffix) |
| `peers` | Inventory IDs or IPs reserved for the whole job, so HSRP partners or redundant uplink switches never reload at the same time |
| `stage_only` | Preload: copy and verify the image only (with `clean_old_images` when needed); no backups (unless `stage_backups`), saves, boot changes or install |
| `stage_backups` | Default false; only with `stage_only`. Also saves the running configuration (`config_backup`) and `show tech-support` (`tech_support`) under `NETOPS_BACKUP_ROOT` before the copy, as job artifacts, so they can be reviewed ahead of the window; `GET /api/v1/jobs/{id}/backup` returns the configuration. Saved even when the switch already runs the target. The upgrade still takes its own baseline when it starts |
| `tech_support` | Default true: save `show tech-support` under `NETOPS_BACKUP_ROOT` (`iosxe/<device>`). The running configuration is always saved there, because validation compares with it |
| `save_config` | Default true: `write memory` when running and startup configuration differ before the upgrade, and again right before the install command: the installer checks the switch's own "configuration modified" flag, which any configuration session sets even when nothing changed, and newer releases refuse to start while it is set. False stops instead when they differ |
| `save_after_validation` | Default true: `write memory` after validation, so startup-config uses the new release's syntax. Skipped when configuration lines were removed |
| `clean_old_images` | Default true: `install remove inactive` before the copy when inactive packages exist or flash is short. It also deletes unused `.bin` files, so it never runs after the copy. False refuses an upgrade while inactive packages exist |
| `allow_bundle_conversion` | Default false: a BUNDLE-mode switch stops; true lets the install convert it to INSTALL mode |
| `config_policy` | How the post-upgrade configuration is compared (below) |
| `minimum_free_bytes` | Flash kept free on every member beyond the image, for package expansion; default 1,500,000,000 |
| `upload_timeout`, `install_timeout`, `reboot_timeout`, `validation_timeout` | Defaults 5400, 3600, 2700 and 1200 seconds; maximums 14400, 7200, 14400 and 86400. `reboot_timeout` runs from the reload until every original member is back on the target, so a large stack can be given up to 4 hours. `validation_timeout` starts after settling and applies to each validation phase on its own |

Steps: reserve the switch and `peers` (the same keys every job takes for those devices);
prechecks; baseline; tech support; image copy and checksum; `write memory` if needed;
`boot system flash:packages.conf` if missing; a recheck that release, stack membership,
install state and configuration are unchanged; the install; a wait until every original
member is back on the target in INSTALL mode, Ready, with a fresh uptime; settling
(`settling_seconds`, default 180); system and configuration validation; traffic
validation; and the final `write memory`.

Prechecks refuse: a member that is not Ready or disagrees between `show version` and
`show switch`; mixed releases or boot modes; hardware outside one supported family or
`approved_models`; an image package for another family (`cat9k_iosxe` for C9300,
`cisco9k_iosxe` or `cisco9k_iosxe_npe` for C9350, `cat3k_caa-universalk9` or its `ldpe`
variant for 3650/3850); a release outside the one-shot install range (C9300 16.6.2 or
later, C9350 17.18.1 or later and 26.1.1a for the C9350-24HX and C9350-48HXN, 3650/3850
16.8.1a through 16.12.x); a C9350 stack going from 17.18.1 to 17.18.3 (Cisco CSCwt90927
can corrupt the primary ROMMON); uncommitted install state or an active auto-abort timer;
and a committed image that does not match the running release on every member.

The image comes from the executor over SCP on the job's own SSH session (the switch needs
`ip scp server enable`), with byte progress in `result.progress`. With `image.device_url`
the switch copies it itself (`copy <url> flash:<image>`); when the switch answers that
the copy failed, the partial file is deleted and the executor pushes the image instead.
A copy that times out is never retried. The switch then runs `verify /sha512` (or
`/md5`) against the published checksum or the executor's verified copy, and every member
must keep `minimum_free_bytes` free.

The install runs as one bounded dialogue that answers only the reload, save-configuration
and packages.conf questions IOS XE asks; any other question stops the job. The latest
installer line is reported as `result.progress.operation.status`, so pollers see the add,
activate and reload phases. The command is sent once; a dropped session is expected, and
only a fresh boot of every member on the target proves the outcome.

### Configuration comparison across releases

A new IOS XE release re-renders the same configuration, so a text diff fails nearly every
upgrade. Validation instead canonicalizes the baseline and post-upgrade running
configurations the same way and compares them as a tree:

- Metadata above `version`, comments, boot lines, certificate bodies and whitespace are
  dropped. Banners compare as one line.
- Order is ignored everywhere except where it is semantic: the entries of IPv4, IPv6 and
  MAC access lists and the classes of a policy map stay ordered.
- Numbered access lists (`access-list 10 permit ...`) and their `ip access-list standard
  10` form are the same list, and access-list sequence numbers are ignored while the
  entry order is still compared.
- Built-in rewrites map `ip domain-name`, `ip domain-lookup` and `ip domain-list` to
  `ip domain name|lookup|list`.
- Built-in ignores drop sections the switch generates itself: the `system-cpp-*` control
  plane class maps and policy, the `SLA-TrustPoint` trustpoint and chain, `service
  call-home` and `call-home`, `license smart` lines, the default `service-template`s,
  `interface AppGigabitEthernet*` and `memory free low-watermark processor`.

Whatever remains is reported as removed or added lines, each with its parent path, such
as `interface GigabitEthernet1/0/1 > spanning-tree portfast`. `result.config_comparison`
holds the counts, the first 50 lines of each with secrets masked, and the `tolerated`
list: each rule that hid a difference, with before and after counts, and the sections
whose order alone changed. The full unmasked differences and the post-upgrade
configuration are private files next to the baseline (`config_differences` artifact).

| `config_policy` | Behavior/default |
| --- | --- |
| `removed`, `added` | `warn` (default; the job ends `completed_with_warnings`), `critical` (validation does not pass, so the job waits for review or fails per `on_timeout`) or `ignore` |
| `rewrite` | Extra `{"name", "line", "parent", "replace"}` rules applied to both configurations: `line` is a regex for a canonical line, `parent` limits it to children of a matching parent line, `replace` may use `\1` |
| `ignore` | Extra `{"name", "line", "parent"}` rules; a matching line is dropped with its children on both sides |
| `ordered_sections` | Extra parent-line regexes whose children are compared in order |
| `builtin_rules` | Default true; false compares with only your rules |

To tune rules, post a configuration from before and after an upgrade you have already
done to `/api/v1/iosxe/config-compare` (`{"before": ..., "after": ..., "config_policy":
{...}}`, or `netops-executor request --kind iosxe-config-compare`). It returns exactly
what validation would report, contacts no device and stores nothing. Add each
difference you accept as a rule in the batch defaults.

System validation requires every original member on the target in INSTALL mode and
Ready, the same models and serial numbers, the target committed on every member, and
`boot system flash:packages.conf`; then the configuration comparison runs. Traffic
validation compares the baseline: with `restore_required` (default), every interface that
was up/up, every CDP and LLDP neighbor (same device and port; a port with several
neighbors, such as a phone with a PC behind it, has each checked on its own, in any
order), every Established BGP peer, every FULL OSPF neighbor and every bundled port-channel member must recover; routes
(default VRF plus each IPv4 VRF) must stay at `min_route_percent` (90) and 802.1X/MAB
sessions at `min_access_session_percent` (90); MAC and ARP counts fail only an explicit
`min_mac_percent` or `min_arp_percent`; HSRP state changes are reported as warnings. A category
that cannot be read before the upgrade is a gap and is never compared. Gates, decisions
and timeouts work as for PAN-OS (`validate_system`, `validate_traffic`,
`validate_current`).

Restore tolerances: `min_interface_percent`, `min_cdp_percent` and `min_lldp_percent`
(default 90 each) let part of a category stay down. When at least that percent of the
baseline objects come back, the rest are reported as warnings and the job ends
`completed_with_warnings`; below it, validation fails with the percent and the objects
missing. Set one to `null` to require every object, as before 0.38.0. BGP, OSPF and
port-channel members stay strict, so a bundled uplink must come back; a single uplink that is
not in a port-channel is only an interface.

`result.validation_report` (IOS XE and 2960-X) is the end-of-job account of what did not
match, refreshed by every sample: `not_restored` (each object with its state before and
after, how many of how many came back, the percent and minimum, and whether it was a
warning or critical), `changed` (other state changes, before and after), `counts` (routes,
MAC, ARP and sessions against their minimums), `not_compared` (gaps), `config` (masked
removed and added lines; full text in the `config_differences` artifact) and `accepted`
(validation gates an operator accepted, with the reason). Email and webhook notifications
list the objects behind each warning.

Failures before the install end `failed` with nothing changed beyond a removed inactive
package set, a copied image, a saved configuration and, on an INSTALL-mode switch, a
corrected boot variable. Once the install is sent, a failure ends `recovery_required`
and keeps the reservations, with one exception: when the installer refuses to start
(`System configuration has been modified. Please save configuration and resubmit
command.`) and `show install summary` then shows nothing pending, nothing inactive and the
original release committed on every member, the job ends `failed` and releases the switch
(`result.install.status` is `refused`); so does a failure after the boot variable was changed on a
BUNDLE-mode switch. `result.rollback` records the previous release and mode. Recovery
uses the switch's own rollback points (`show install rollback`, then `install rollback
to id <n>`), or a new job to the previous release. IOS XE upgrades are tested against
simulated stacks and canned IOS XE output only; lab acceptance on your hardware and
releases is required, especially for the table parsers, SCP to `flash:`, the install
dialogue and the configuration rules.

## Cisco Catalyst 2960-X upgrades (classic IOS)

Classic IOS jobs upgrade WS-C2960X and WS-C2960XR switches and FlexStack-Plus stacks on IOS
15.2. They take the same request as IOS XE jobs, minus the install-mode options, and use
`/api/v1/ios/plan`, `/api/v1/ios/jobs` and `/api/v1/ios/upgrade-batches` (CLI kinds `ios`
and `ios-batch`):

```json
{
  "name": "Change791",
  "defaults": {
    "target_version": "15.2(7)E10",
    "allowed_source_versions": ["15.2(7)E3", "15.2(7)E8"],
    "image": {"name": "c2960x-universalk9-tar.152-7.E10.tar", "sha256": "REPLACE_WITH_SHA256",
              "md5": "CISCO_PUBLISHED_MD5",
              "device_url": "http://images.example.com/c2960x-universalk9-tar.152-7.E10.tar"}
  },
  "waves": [
    {"wave": 1, "upgrade_at_a_time": 1, "devices": ["access1"]},
    {"wave": 2, "upgrade_at_a_time": 20, "devices": ["access2", "access3"]}
  ]
}
```

The image is the release's `.tar` (`c2960x-universalk9-tar.<release>.tar`; the name must
carry the target release, so `15.2(7)E10` needs `152-7.E10`). The switch verifies it with
`verify /md5` by default (`image.verify` can be `sha512`). `minimum_free_bytes` defaults to
3,000,000; the other options (`peers`, `stage_only`, `tech_support`, `save_config`,
`save_after_validation`, `config_policy`, `validation_policy`, timeouts) behave as for IOS
XE.

The upgrade uses Cisco's own `archive download-sw`, never a hand-set boot variable:

1. Prechecks: every member Ready and agreeing between `show version` and `show switch`, one
   release, WS-C2960X/WS-C2960XR hardware (and `approved_models`), a `c2960x-universalk9`
   image, an allowed source release, and no extracted target image already on flash.
2. The `.tar` goes to the master's `flash:` with `copy <device_url> flash:` first and SCP
   from the executor as the fallback, then is checksum-verified. The master needs room for
   the `.tar` plus the extracted image, and every other member (`flash<N>:`) room for the
   extracted image, plus `minimum_free_bytes`. When the master cannot hold both but
   `device_url` is set, `archive download-sw` reads the `.tar` straight from the URL
   instead; the switch then checks the archive itself, not against the request's checksum.
   `stage_only` preloads the `.tar` and needs that room.
3. A recheck that release, membership, configuration and boot paths are unchanged.
4. `archive download-sw /imageonly /safe flash:<tar>` (or the URL). `/safe` keeps the running
   image until the new one is in place, and the command extracts the image onto every
   member and points each member's boot path at it. `show boot` must then name the target on
   every member, or the job stops before the reload. The `.tar` is deleted.
5. `write memory` if only the boot path changed the saved configuration, then `reload`,
   answering only `Proceed with reload? [confirm]`.
6. The wait for every original member back on the target, Ready, with a fresh uptime, then
   settling, system validation (members, models, serials, boot paths and the configuration
   comparison described for IOS XE) and traffic validation.

Failures before `archive download-sw` end `failed`, leaving at most a copied `.tar` and a
saved configuration. From `archive download-sw` on, a failure ends `recovery_required`,
because boot paths may already name the new image. `result.rollback` records the previous
release and boot paths. `archive download-sw` removes the old image after a successful
install, so recovery is another job to the previous release's `.tar`. 2960-X upgrades are
tested against simulated stacks only; lab acceptance is required, especially for the
`archive download-sw` output, `show boot` on a stack, member flash names and the reload
prompt.

## Local account password rotation

`POST /api/v1/password-rotation/jobs` changes a local account password or creates
the account if it is missing. It supports every generic SSH device type: `linux`,
`f5`, `opengear`, `cisco_ios`, `cisco_nxos`, `arista_eos`, `fortinet`, and `paloalto_panos`.
Juniper Junos, ArubaOS 8 controllers, Check Point Gaia, Aruba ClearPass and Infoblox
are available as [preview platforms](#preview-platforms-junos-arubaos-check-point-clearpass-infoblox).
To rotate an account everywhere a Panorama manages it, see
[Panorama-wide rotation](#panorama-wide-rotation-templates-and-every-firewall).
Use `POST /api/v1/password-rotation/plan` with the same body to validate the request
and inspect the steps without contacting the device. Both require the API bearer
token. Swagger at `/docs` includes the request schema and an example.

```json
{
  "device": "192.0.2.72",
  "device_type": "opengear",
  "username": "automation",
  "password": "REPLACE_WITH_DESIRED_PASSWORD",
  "create_if_missing": true,
  "verification": "ssh_login",
  "queue": "priority"
}
```

Supply the desired **new** password in `password`. The connection uses the
existing SSH credentials, selected automatically when `credential_profiles` is
omitted. `device_type` is inherited from inventory when omitted; an unregistered
IP defaults to `linux`, so specify the type for a network appliance. The username
identifies the account to create or update; it does not rename another account.
This manages local accounts, not TACACS/RADIUS/LDAP identities or AAA order.

**TACACS and other non-root logins.** On `linux` and `opengear`, a login without UID 0
(a TACACS user, for example) runs every account command through `sudo` on a terminal,
answering sudo's prompt with the selected credential's own password, as an operator's
`sudo -i` would. Pre-validation proves sudo works first and stops at the first rejected
sudo password, so a TACACS account is never retried into a lockout; `result.privilege`
is `sudo` when it was used. Secrets for the root command (the `chpasswd` line, the
`local_hash` check, Opengear's `config -P` prompt) are sent only after the root shell
has turned terminal echo off, so they never appear in a command line, the process list
or the job output.

**Proof that the device accepted the change.** A login whose role or TACACS command
authorization does not allow account changes may get an error, or an acknowledgement
for a change that was never applied. The worker never trusts the acknowledgement: it
reads the account again on a fresh session (the stored hash, or a digest of the Linux
shadow entry, which never leaves the device). When that proves the account unchanged,
the job **fails cleanly** with `change_accepted: false`, the device lock is released,
and the error says whether the device refused it for the login's privileges
(permission denied, command authorization failed). Nothing needs recovery. A write
whose effect cannot be proved either way still ends in `recovery_required`. On success,
`result.change_accepted` is `true` and `result.confirmed` lists what was proved, such as
`account_changed`, or for Palo Alto `candidate_hash`, `commit` and `running_hash`.

Existing accounts retain their roles, groups and access settings. A locked Linux
account (`passwd -S` state `L`/`LK`, such as Ubuntu's default `root` or a key-only
service account) is refused before any write, because `chpasswd` would also remove
the lock; unlock it deliberately first. When the account
is missing, omitting `new_account` (or setting it to null) creates a **full
administrator** by default. Set `create_if_missing: false` to require an existing
account. Supply `new_account` to override creation privileges; explicit options
must include the platform's required role, privilege or groups and are not merged
with administrator defaults.

Defaults are `sudo` membership on Ubuntu/Debian, `wheel` on RHEL-family Linux,
`admin` group on Opengear, F5 `admin` across all partitions with `bash` shell,
IOS privilege 15, NX-OS `network-admin`, EOS `network-admin` with privilege 15,
FortiGate `super_admin` with the `root` VDOM, and Palo Alto `superuser`. Linux defaults require an
installed `sudo` and the existing administrative group; the worker checks full
sudo access after creation and requires recovery if local policy does not grant it.
Unknown Linux distributions require explicit `new_account` options. The worker
does not edit sudoers policy. See the standard administrative-group configuration
for [Ubuntu](https://ubuntu.com/server/docs/security-users/) and
[RHEL](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_basic_system_settings/managing-sudo-access_configuring-basic-system-settings).

Examples of explicit creation options:

| `device_type` | `new_account` example | Operation and persistence |
|---|---|---|
| `linux` | `{"groups": ["sudo"], "shell": "/bin/bash"}` | Root shell; `useradd` for creation and `chpasswd` via stdin. On RHEL, use the configured group such as `wheel`. `{"groups": []}` explicitly creates an ordinary user. Groups must exist. |
| `f5` | `{"role": "admin", "partition": "all-partitions", "shell": "tmsh"}` | Native `auth user` create/modify, then `save sys config`. Existing `root` uses the native password prompt. |
| `opengear` | `{"groups": ["admin"]}` | Root shell on legacy IM7200/CM7100/ACM7000; config user slots, native password prompt and `config -a`. For ordinary users, select the existing `users` group and arrange required port access separately. |
| `cisco_ios` | `{"privilege": 15}` | IOS/IOS XE `username ... secret`, then `write memory` and running/startup account comparison. |
| `cisco_nxos` | `{"role": "network-admin"}` | Native username with SHA-256 hash input; copy running to startup and compare the account. |
| `arista_eos` | `{"role": "network-admin", "privilege": 15}` | Native username with SHA-512 hash input; `write memory` and running/startup account comparison. |
| `fortinet` | `{"role": "super_admin", "vdom": "root"}` | Local administrator in `config system admin`; `next`/`end` persists it. Handles global scope when VDOMs are enabled. |
| `paloalto_panos` | `{"role": "superuser"}` | Direct SSH password prompt or Panorama XML API proxy, followed by a checked firewall commit. Other creation roles: `superreader`, `deviceadmin`, `devicereader`. |
| `juniper_junos` (preview) | `{"role": "super-user"}` | `configure private`, SHA-512 `encrypted-password`, only-this-account `show \| compare`, `commit check`, `commit`. |
| `aruba_os` (preview) | `{"role": "root"}` | `mgmt-user` at `/mm/mynode` with the native password prompts, then `write memory` when only this account is pending. |
| `checkpoint_gaia` (preview) | `{"role": "adminRole"}` | clish `lock database override`, `set user ... password-hash` (SHA-512), `save config`. New users get `/etc/cli.sh`, never UID 0. |
| `clearpass` (preview) | `{"role": "Super Administrator"}` | REST `admin-user` through `http_target`; the role is a ClearPass privilege level. |
| `infoblox` (preview) | `{"groups": ["admin-group"]}` | WAPI `adminuser` through `http_target`; exactly one admin group. |

For rotation of an existing F5 account without allowing creation:

```json
{
  "device": "192.0.2.10",
  "device_type": "f5",
  "username": "admin",
  "password": "REPLACE_WITH_DESIRED_PASSWORD",
  "create_if_missing": false,
  "verification": "local_hash"
}
```

F5 local accounts are synchronized device-group configuration. On a member of a
sync-failover pair, the worker requires the pair to be `In Sync` with both members
on the same version and build before any write, and reserves the peer and pair as
the upgrade workflow does. After `save sys config` it runs `config-sync to-group`
(or relies on automatic sync when the group has it enabled) and waits up to 120
seconds for `In Sync`; `result.config_sync` reports `in sync` or `standalone`.
A sync that does not complete requires recovery: inspect both members before
syncing in either direction, since a sync from the peer would restore the old
password. Confirm on your release whether the `root` password is synchronized;
if it is not, rotate each member's `root` separately.

The default `verification: ssh_login` makes a fresh, password-only SSH
connection with exactly the requested username/password and the same host-key
trust policy. It never uses fallback credentials to verify the new password.
A rejected authentication stops after one attempt: it opens a review gate by
default, or fails when `validation_policy.on_timeout` is `fail`. Transport
failures may retry within `validation_timeout` (default 60 seconds). SSH login can
be controlled by remote AAA, SSH access restrictions or MFA; this job does not
change those settings to make verification pass.

A job waiting at that review gate keeps the device locked, so later jobs for the
device wait too (the console's Overview tab shows this). The common
cause is AAA order: a device that checks TACACS or RADIUS before local accounts
(`aaa authentication login default group tacacs+ local`) only uses the local
account when those servers do not answer, so the new local password cannot log
in. Use `verification: local_hash` on those devices.

`verification: local_hash` checks the local password without a login attempt on
Linux, F5, Opengear, Palo Alto, Junos, Check Point, Arista EOS or NX-OS. F5 non-root,
Opengear, Palo Alto, Arista EOS (`secret sha512`) and NX-OS (`password 5`) use
supported SHA-crypt/MD5-crypt formats read from the configuration; Linux and F5 root require target-side Python with `crypt` and `spwd`
modules (available in Python 3.9–3.12, removed in 3.13). Unsupported verification
fails or opens review; it is never reported as verified. A readable hash that does
not match is definitive: like a rejected login, it opens review (or fails)
immediately instead of sampling again. This option is useful
for local fallback accounts or an F5 admin account without SSH access.

IOS defaults to `ios_algorithm: scrypt`. Use `sha256` when that is the approved
supported algorithm, or explicitly select `legacy` for older releases requiring
the device's default secret algorithm. The job does not silently downgrade the
hash algorithm. IOS accounts using `username ... password` must be migrated to
`secret` separately; the job does not delete/recreate them and lose their settings.
EOS/NX-OS accept locally generated hash input; ensure the supplied plaintext meets
your password policy, since the device may not enforce complexity on imported
hashes. NX-OS encrypted account creation does not create a matching SNMP user.
FortiGate remote/wildcard administrators and Linux directory-account collisions
are refused. Password changes follow the native platform’s password-aging behavior. SSH access policy and MFA are not changed.

Passwords must contain 1–256 UTF-8 bytes without control characters. IOS additionally
requires a single ASCII token of at most 128 characters; whitespace, quotes,
backslash, `?`, pipe and semicolon are rejected before submission. Infoblox
passwords must be printable ASCII. FortiGate
passwords cannot contain `?`, which the FortiOS CLI treats as a help request even
inside quotes. FortiGate per-administrator tables such as `config gui-dashboard`
are preserved and never used as access settings. Other native
platform password limits and policies still apply. No raw password commands,
password hashes or account configuration are included in job results.

Rotation requires `NETOPS_CREDENTIAL_KEY_FILE`. The desired password is encrypted
in a separate `job_secrets` SQLite table, outside the public job request. Responses,
events and completion webhooks omit it. `/api/v1/credentials/rotate` re-encrypts
both credential profiles and job secrets when rotating the keyring. Keep the
keyring available for queued jobs and verification continuations. The encrypted
password is kept only while the job is `queued`, `running` or `needs_review`; any
other status (success, failure, cancellation, expiry, `recovery_required`,
resolution) erases it in the same transaction. A salted scrypt digest remains for
idempotency checks, so replaying a key with the same password returns the original
job and a different password returns 409. Upgrading to 0.20.0 erases the passwords of
jobs that had already finished; replaying the idempotency key of such a job returns 409.

A submission returns HTTP 202 and a job `id`. Poll `GET /api/v1/jobs/{id}` and its
`/events`; results include `username`, `device_type`, `action` (`created` or
`updated`), `saved`, `verification`, and `verified`. An accepted manual review is
recorded separately and does not set `verified: true`. Validation decisions resume
verification without resending the password change. Unknown write/save outcomes,
worker loss, or cancellation after a write retain the recovery reservation. A
started password change finishes its save before acknowledging cancellation.
No password write is automatically replayed or rolled back.

Jobs support `start_at`, `latest_start_at`, queue selection (default `priority`),
`Idempotency-Key`, completion webhooks, and the existing cancellation/recovery
controls. Submit from the CLI with `netops-executor request --kind password-rotation --file rotation.json`, or use the web console's password-rotation example. Protect
any client-side input file; the server's encrypted storage does not encrypt files
created by the caller. The console clears its request editor after successful
submission.

Device password changes **do not overwrite credential profiles** automatically:
a profile may be shared by multiple devices. After successful verification, update
the intended target-scoped profile through `PUT /api/v1/credentials/{profile}` from
the controller. The existing credential selection/usage audit records which
profile performed the operation.

References: [F5 auth user](https://clouddocs.f5.com/cli/tmsh-reference/v16/modules/auth/auth_user.html),
[Opengear CLI reference](https://ftp.opengear.com/download/documentation/manual/previous%20versions/Opengear%20CLI%20and%20Scripting%20Reference_4-5.pdf),
[Cisco IOS username](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-cr-t2.html),
[NX-OS accounts](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-105x/m-configuring-user-accounts-and-rbac.html),
[EOS user security](https://www.arista.com/en/um-eos/eos-user-security),
[FortiGate local administrators](https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/562247/local-authentication),
and [Linux chpasswd](https://man7.org/linux/man-pages/man8/chpasswd.8.html).
Automated coverage uses simulated device CLI responses and real loopback SSH
authentication. Validate account behavior on your exact vendor releases before a
fleet rollout; no production device passwords were changed during implementation.

### Palo Alto password rotation: SSH and Panorama

Use `device_type: paloalto_panos` with the same password-rotation endpoint. A
direct SSH request uses existing SSH credentials and defaults to fresh SSH login
verification:

```json
{
  "device": "192.0.2.10",
  "device_type": "paloalto_panos",
  "username": "automation",
  "password": "REPLACE_WITH_DESIRED_PASSWORD"
}
```

To reach the firewall through Panorama, add the configured HTTP target ID and
firewall serial. The `device` IP (or inventory entry's host) must match the
management IP Panorama reports for that serial:

```json
{
  "device": "192.0.2.10",
  "device_type": "paloalto_panos",
  "panorama": "panorama",
  "serial": "012345678901",
  "username": "automation",
  "password": "REPLACE_WITH_DESIRED_PASSWORD",
  "commit_timeout": 600
}
```

Panorama mode uses the existing `http_targets` configuration, TLS verification
or certificate pinning, and a configured read-only authentication probe. It tries
eligible HTTP profiles automatically; use `http_credential_profiles` to select
specific profiles. `credential_profiles` selects SSH profiles and is rejected
with `panorama` to avoid choosing the wrong credential type. Credential attempts
and the successful profile are audited through the normal job fields.

Panorama requests proxy to the firewall using `target=<serial>` and update its
local administrator configuration. This job does not edit Panorama templates; to
change an account a template defines, use
[Panorama-wide rotation](#panorama-wide-rotation-templates-and-every-firewall). Creating
a local account whose name a pushed template already defines is refused, since the
local copy would silently override the template's. The default verification for Panorama is `local_hash`: read the
committed firewall hash through Panorama and compare it with the requested
password, without a direct firewall connection. This verifies the stored password,
not SSH access or AAA selection. Explicit `verification: ssh_login` additionally
requires direct SSH reachability from the executor to the firewall.

Missing accounts default to `superuser`; existing roles and authentication settings
are preserved. External-authentication and certificate-only administrators are
refused. Direct SSH uses the native password/confirmation prompt, with at most two
answers. Panorama requests a native password hash from the firewall, verifies it,
then sets the account through the XML API. Imported hashes may not enforce the
same password complexity/history checks as the interactive password prompt, so
the controller must supply a policy-compliant password. Supported hash formats
are SHA-256 Crypt, SHA-512 Crypt and MD5 Crypt (maximum one million rounds);
unsupported or unreadable hashes stop the operation without a blind commit.

The worker requires a clean candidate configuration, acquires and verifies device
configuration/commit locks, and compares candidate and running configuration before
committing. It refuses a commit if it detects changes outside the requested account.
Use a dedicated administrator for automation: PAN-OS locks belong to the administrator
and cannot isolate concurrent sessions sharing that same identity. The executor
reserves both the management endpoint and discovered firewall serial, coordinating
password jobs with PAN-OS upgrade reservations.

Commit completion is bounded by `commit_timeout` (default 600 seconds). The worker
checks the committed account before reporting `saved: true`, then performs the
selected verification. A lost commit response is never replayed. Through Panorama,
a lost commit-job status response is read again until the deadline, since the
commit already runs.

**Restricted admin roles (TACACS).** A login whose admin role may not edit
administrators or commit is detected rather than assumed to have worked:

| What happens | How the worker proves it | Job outcome |
| --- | --- | --- |
| The set is refused (for example API error 403) | The candidate still equals the clean baseline | `failed`, `change_accepted: false`, "permission denied" |
| The set is acknowledged but nothing is staged | Same | `failed`, `change_accepted: false` |
| The locks cannot be taken | Nothing staged; only locks this job verified as its own are ever removed | `failed`, `change_accepted: false` |
| The commit is refused, or its job fails | The running configuration still equals the baseline; the staged change is reverted (`load config from running-config.xml`) and the candidate is read back | `failed`, `change_accepted: false`, "reverted" |
| Anything else (a partial stage, a lost commit, a revert that fails) | Cannot be proved | `recovery_required` |

The job releases its configuration and commit locks whenever the outcome is known.
Interrupted changes keep recovery state, and their locks and candidate changes stay
for manual inspection.
Direct SSH applies its CLI output settings to every new CLI session, including a
validation continuation or a reconnect after a failed command.
Validation continuations only repeat verification, and manual acceptance remains
distinct from a verified password.

References: [PAN-OS administrator CLI](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClFrCAK),
[administrator password XML API](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClkTCAS),
[configuration locks](https://pan.dev/ansible/docs/panos/guides/use-config-lock/),
and [PAN-OS lock behavior](https://docs.paloaltonetworks.com/ngfw/administration/firewall-administration/launch-the-web-interface/manage-locks-for-restricting-configuration-changes).
Coverage includes a real loopback SSH CLI/password dialogue and simulated Panorama
API responses; physical Palo Alto release acceptance remains required before rollout.

### Panorama-wide rotation: templates and every firewall

`POST /api/v1/password-rotation/panorama/jobs` rotates one administrator everywhere a
Panorama manages it. `POST /api/v1/password-rotation/panorama/plan` validates the same
body without contacting anything. It is a preview: set `allow_preview: true` after
trying it against a non-production Panorama.

```json
{
  "panorama": "panorama",
  "username": "automation",
  "password": "REPLACE_WITH_DESIRED_PASSWORD",
  "allow_preview": true
}
```

1. **Discover (read-only).** With `templates` (default true), Panorama must have no
   uncommitted changes. The job lists every template and template stack that defines
   the account, and the firewalls those reach. With `firewalls` (default true), it
   asks every connected firewall, through Panorama, whether it has the account
   configured locally. `serials` limits the firewall phase.
2. **Templates.** Under a Panorama lock, the new hash goes into each template that
   defines the account with a local password. Templates where the account uses
   external authentication are skipped. The job proves that only those hashes changed,
   then **commits on Panorama only**. Nothing is pushed: `result.push_required` lists
   the firewalls whose template stacks include a changed template, to push when you
   choose.
3. **Firewalls.** Each firewall with a local copy is rotated through Panorama, one at
   a time, with the same proofs as a single-firewall job, and verified by its
   committed hash. Firewalls that receive the account only from a template are left
   to the push.

`result.templates` and `result.firewalls` give each one's `status`: `committed` or
`rotated`; `skipped` with a `reason` (pending local changes, external authentication,
no local account, not connected); or `not_accepted` with a `reason` (refused for the
login's admin role, refused commit reverted). `result.summary` counts them. Any
skipped or not-accepted entry makes the job `completed_with_warnings`. A firewall
whose outcome cannot be proved stops the job as `recovery_required`. The remaining
firewalls are left untouched, and a continuation never replays a firewall left
mid-change.

Each firewall must accept the hash format Panorama generates, so keep firewalls and
Panorama on compatible PAN-OS releases. Both members of an HA pair are rotated
independently. Panorama's own local administrators are not part of this job; rotate
them with a direct `paloalto_panos` SSH job to Panorama.

### Preview platforms: Junos, ArubaOS, Check Point, ClearPass, Infoblox

These platforms were built from vendor documentation and tested against simulated
devices, not lab hardware. Each request must set `allow_preview: true`. Run the
first rotation on a non-production device and check its `result.confirmed`.

- **Juniper Junos** (`juniper_junos`). Uses `configure private`, which Junos refuses
  while others have uncommitted shared changes. Only this account's change may
  appear in `show | compare`. A refused set or commit is rolled back and proved
  unchanged. Accounts with no local `encrypted-password` (remote or template users),
  and `root`, are refused. The login class needs the `secret` permission to read
  hashes.
- **ArubaOS 8** (`aruba_os`). Mobility Controllers and Conductors. Uses the device's
  own `/mm/mynode` `mgmt-user`. Any pending change on any node is refused before the
  write, because `write memory` would commit it too. An existing account keeps its
  role. Verification is `ssh_login` only.
- **Check Point Gaia** (`checkpoint_gaia`). Uses clish (the login must land in
  clish, not expert mode). `lock database override`, a SHA-512 `password-hash`
  (R81 or later), then `save config`. Rotate each cluster member separately.
- **Aruba ClearPass** (`clearpass`) and **Infoblox** (`infoblox`). These use HTTPS
  APIs, not SSH. Give `device_type`, `http_target` (an entry in `http-targets.json`
  with a read-only `auth_probe_path`) and optionally `http_credential_profiles`.
  `device` is just a label. Verification is `api_login`, one login as the rotated
  account with the new password.
  - **ClearPass:** the session uses an `oauth2` HTTP credential (an API client with
    the client-credentials grant; `token_path` defaults to `/api/oauth`). ClearPass
    admin users have no API login of their own, so `api_login` uses the OAuth
    password grant. That needs a **second** API client with the password grant,
    saved as an `oauth2` profile named `<http_target>-password-grant`, and a
    ClearPass service that authenticates the Admin User Repository for that grant.
    Without that service, a correct password is reported as rejected and the job
    goes to review. The job refuses before any write if the profile is missing.
  - **Infoblox:** the session uses `basic` credentials. The WAPI version comes from
    the target's `auth_probe_path`, for example `/wapi/v2.12/grid`. Remote and SAML
    administrators are refused, and so is rotating the account the API session
    itself logs in with.

## Opengear IM7200 upgrades

The legacy IM7208, IM7216, IM7232 and IM7248 family uses a Linux shell and
`netflash`, not the newer Operations Manager `ogcli`/RAUC firmware process.
Submit to `POST /api/v1/opengear/jobs`, or send the same body to
`POST /api/v1/opengear/plan` to inspect the steps without contacting the device:

```json
{
  "device": "192.0.2.72",
  "target_version": "5.3.3",
  "allowed_source_versions": ["5.3.1"],
  "image": {
    "name": "im72xx-5.3.3.flash",
    "sha256": "REPLACE_WITH_APPROVED_IMAGE_SHA256"
  },
  "config_backup": true,
  "backup_directory": "opengear/change-123",
  "stage_only": false,
  "validation_policy": {
    "noncritical_differences": "warn",
    "restore_interfaces": false,
    "on_timeout": "needs_review"
  }
}
```

Versions are illustrative; supply an approved vendor firmware image and digest in
`IMAGE_ROOT`, or its HTTPS `image.source_url`. The executor does not choose an
upgrade path or download a latest release automatically. `allowed_source_versions`
is an exact allowlist. Downgrades are rejected. An upgrade from below 4.13.3 to
5.x or later is rejected: upgrade to a vendor-approved intermediate release first.
An already-target device is validated without reflashing.

### Stage firmware, then upgrade

These calls use the same device, image and checksum but create **separate jobs**.
Replace `REMOTE_IP`, the device IP, versions, filename and checksum with your
values. Set `NETOPS_API_TOKEN` in the calling shell. The image must be in the
remote executor's `IMAGE_ROOT`, or add an HTTPS `source_url` inside `image`.

First, stage and verify the firmware without a configuration backup, flash or
reboot:

```bash
curl -X POST "http://REMOTE_IP:8080/api/v1/opengear/jobs" \
  -H "Authorization: Bearer $NETOPS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: opengear-192.0.2.72-stage-5.3.3" \
  -d '{
    "device": "192.0.2.72",
    "target_version": "5.3.3",
    "allowed_source_versions": ["5.3.1"],
    "image": {
      "name": "im72xx-5.3.3.flash",
      "sha256": "REPLACE_WITH_64_CHARACTER_SHA256"
    },
    "stage_only": true
  }'
```

When ready to upgrade, submit a new job with `stage_only: false`. This backs up
the configuration, verifies the staged image, flashes the firmware, reboots,
and validates the device:

```bash
curl -X POST "http://REMOTE_IP:8080/api/v1/opengear/jobs" \
  -H "Authorization: Bearer $NETOPS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: opengear-192.0.2.72-upgrade-5.3.3" \
  -d '{
    "device": "192.0.2.72",
    "target_version": "5.3.3",
    "allowed_source_versions": ["5.3.1"],
    "image": {
      "name": "im72xx-5.3.3.flash",
      "sha256": "REPLACE_WITH_64_CHARACTER_SHA256"
    },
    "stage_only": false,
    "config_backup": true,
    "reboot_timeout": 900,
    "validation_timeout": 600
  }'
```

Use a **different idempotency key** for staging and upgrading. Reuse a key only
when retrying the identical request; changing the payload with the same key
returns a conflict. A prior staging job is optional: the upgrade job transfers
the firmware when a verified copy is not already present.

Both examples use the default device staging directory `/tmp`, which is cleared
on reboot. For persistent staging, add `"staging_directory": "/var/mnt/storage.usb"`
to **both** payloads if that storage is mounted. A later upgrade reuses the image
only when it is still present in the same staging directory and its checksum
matches.

Each submission returns a job `id`. Replace `JOB_ID` with that value to poll
staging or upgrade progress:

```bash
curl "http://REMOTE_IP:8080/api/v1/jobs/JOB_ID" \
  -H "Authorization: Bearer $NETOPS_API_TOKEN"
```

Wait for staging to finish successfully before submitting the upgrade. Check the
job status and result; accepting a request with HTTP 202 does not mean the device
operation has completed. Credentials are selected automatically when
`credential_profiles` is omitted.

### Upgrade behavior and prerequisites

Inventory may use `device_type: opengear`; raw management IPs also work. A root
shell (UID 0), or an account authorized to use `sudo` such as a TACACS login, is
required. For a login without UID 0, each command runs through `sudo` on its own SSH
terminal, as an operator's `sudo -i` does, so `requiretty` policies, sudo's lecture
(shown again after every reboot because `/var` is a tmpfs), TACACS/PAM prompt wording
and a PAM stack that asks twice all work. The executor answers password prompts with
the password of the selected SSH credential, at most twice per command and never on a
command line; `Sorry, try again` or a third prompt stops the job at once so a wrong
password cannot lock the TACACS account. Passwordless sudo also works. Output is used
only after the root shell confirms UID 0.

SCP cannot run through sudo's terminal. With sudo, the login account copies files
through its own private `/tmp/netops-transfer.*` directory (mode 0700), and root moves
the image into, or copies the configuration export out of, the root-only staging
directory, so the SHA-256 checks still run as root. Uploading through sudo needs free
`/tmp` space for the image, in addition to the staging directory's own check when it is
on another filesystem. The unencrypted configuration export is readable only by the login
account while it is copied, and the directory is removed afterwards.
SCP, `config`, `netflash`, and either `sha256sum` or OpenSSL with SHA-256 are required.
The worker identifies the IM7200 model/version from `/etc/version` (and
`config -g config.system.model` when the version identifies only IM72xx),
records the Ethernet MAC and Linux boot ID, and verifies the approved
model allowlist when `approved_models` is provided. An unidentified device or
another Opengear family fails before flashing. Omit `credential_profiles` for the
normal SSH profile selection/fallback, including after reboot; profile usage is
reported with the job. A successful login without root or sudo privilege fails preflight.
Legacy BusyBox releases use `df -k` and shell ownership checks; GNU `df -P` and
`stat` are not required.

The workflow exports `config -e <file>.opg`, copies the configuration back over
SCP, verifies its SHA-256, and records a downloadable artifact. This native backup
is **unencrypted**, stored with mode 0600 under `BACKUP_ROOT`; protect the backup
storage. Configuration contents are not put in job output. Download through
`GET /api/v1/jobs/{id}/backup` or the artifact endpoint.

Firmware is staged in a private device directory, checked against the approved
SHA-256, and checked again immediately before `netflash <local-image-path>`.
The installer retains netflash's native image checks; it never passes product,
version or checksum bypass flags. The command flashes and reboots as one step.
There is no separate install-without-reboot mode or target partition selection.
Use `stage_only: true` to preload without configuration backup, flash or reboot.
A later job reuses a verified image under the same staging directory by digest.
The default `staging_directory: /tmp` is lost on reboot and consumes temporary
storage. For persistent preloads, specify an existing, mounted directory such as
`/var/mnt/storage.usb`. The worker checks free space plus `minimum_free_bytes`
(default 32 MiB) and never deletes unrelated files to make room.

After flashing, the same model and MAC must return on a **new boot ID** running
the exact target version within `reboot_timeout` (default 900 seconds). Command
rejection, an unverified reboot, or loss of the worker requires recovery and keeps
the device reserved. A flash command is never automatically replayed. Cancellation
before flashing stops at a checkpoint; after flashing starts the worker observes
the reboot before stopping and retaining the recovery reservation.

Post-validation records system identity, configuration checksum and physical
Ethernet interface states. Configuration changes (including firmware migrations)
and lost Ethernet links are warnings by default. Set `restore_interfaces: true`
to require previously up links, or `noncritical_differences: require_review` to
review differences. Validation is bounded by `validation_timeout` (600 seconds).
Manually complete the job to accept a gate's findings; completed flash steps are
not repeated. These checks do not prove serial-console access,
cellular connectivity, Lighthouse enrollment or end-to-end reachability; check
those from the controller with separate SSH/SNMP jobs when required.

There is **no automatic IM7200 partition rollback** in this workflow. The source
version is recorded and the config backup retained for operator recovery. Firmware
recovery and any downgrade follow the vendor's procedure.

For batches, use `/api/v1/opengear/upgrade-batches` with `name`, shared `defaults`,
optional per-device `overrides`, and `waves`:

```json
{"name": "console-servers", "defaults": {
  "target_version": "5.3.3", "allowed_source_versions": ["5.3.1"],
  "image": {"name": "im72xx-5.3.3.flash", "sha256": "REPLACE_WITH_APPROVED_IMAGE_SHA256"}
}, "waves": [
  {"wave": 1, "upgrade_at_a_time": 1, "devices": ["192.0.2.72"]},
  {"wave": 2, "upgrade_at_a_time": 2, "devices": ["192.0.2.73", "192.0.2.74"]}
]}
```

Jobs and batches support `start_at`, `latest_start_at`, explicit `queue` (default
`upgrade`), and `Idempotency-Key`. Shared worker leases, reservations, manual
completion, completion webhooks, job/events/artifact polling and Swagger schemas
apply. CLI submission uses `netops-executor request --kind opengear --file job.json`
or `--kind opengear-batch` (see `request --help`). The web console includes both
payload examples.

Vendor references: [console-server user manual](https://ftp.opengear.com/download/documentation/manual/current/ACM/Opengear%20User%20Manual.pdf),
[CLI and scripting reference](https://ftp.opengear.com/download/documentation/manual/previous%20versions/Opengear%20CLI%20and%20Scripting%20Reference_4-5.pdf),
and [upgrade prerequisites](https://ftp.opengear.com/download/opengear_appliances/end_of_sale_products/current/readme-prior-to-upgrade.pdf).
Physical lab verification on an IM7248-2-DAC covered 4.13.6 → 5.5.2 through the
executor API and worker using an administrator SSH account with password-authenticated
sudo: configuration export/download, SCP staging and SHA-256 verification, native
netflash, a new boot on 5.5.2, retained device identity and Ethernet state, and restored
SSH/HTTPS access. That test used `sudo -S` without a terminal and SCP through sudo; the
terminal-based sudo and `/tmp` transfer path for TACACS logins (0.24.1) is covered by
tests, including a loopback SSH server that enforces `requiretty`, and still needs
validation on a physical unit. The device returned after about ten minutes. Configuration checksum
validation detected added storage-format/system-name fields and changed SD device/mount
settings; XML comparison found no removed fields or changes to user/network settings.
Review configuration differences before accepting the validation gate. Other hardware
and release paths still require a lab test before widening a wave.

## FortiGate upgrades (FortiOS 7.4)

FortiGate jobs upgrade standalone FortiGates and FGCP clusters over the audited SSH session
(`fortinet` device type), optionally with FortiManager. Each cluster is one job, addressed
to its primary.

```json
{
  "name": "Change792",
  "defaults": {
    "allowed_source_versions": ["7.4.4"],
    "image": {"name": "FGT_600E-v7.4.5.F-build2702-FORTINET.out", "sha256": "REPLACE_WITH_SHA256",
              "version": "7.4.5", "build": 2702},
    "software_source": "executor",
    "stage_only": true
  },
  "waves": [{"wave": 1, "upgrade_at_a_time": 20, "devices": ["fw-branch1", "fw-branch2"]}]
}
```

**Staging.** FortiOS stages firmware into its alternate partition only by pulling it
over FTP, TFTP or USB (`execute restore secondary-image`). For each staging the executor
runs a one-time FTP server and the FortiGate pulls the verified image from it. The server:

- uses a random login, which is redacted from job output;
- serves only that one file, read-only and in passive mode;
- accepts connections only from the FortiGate's address (its management IP, or
  `staging_source_address`);
- closes when the pull ends.

Set `NETOPS_STAGING_ADDRESS` to the executor address the FortiGates reach, and allow TCP
from them to `NETOPS_STAGING_PORTS` (default 2121-2140; the server uses one port for
control and one for data). FTP is cleartext. The one-time login and the FortiOS
signature check on the image limit the exposure.

`stage_only: true` preloads ahead of the window. The job checks the firmware, model, image
package and release, then stages the image. If the alternate partition already holds the
build it skips the pull. It never reboots. A later upgrade job finds the staged build and
reuses it.

**Sources.** `software_source: "executor"` drives the FortiGate directly.
`software_source: "fortimanager"` (with `fortimanager`, an HTTP target authenticated with an
API key as a bearer token, and `adom`) also:

- looks the device up by serial;
- runs FortiManager's upgrade preview (`/um/image/upgrade` with `f_preview`), which must
  reach the target build, so the image is proven available on FortiManager ahead of time;
- runs cluster upgrades;
- after a standalone reboot it did not run, asks FortiManager to retrieve the
  configuration. If that request fails, the job ends `completed_with_warnings`.

**Activation.**

- **Standalone:** `execute set-next-reboot secondary` and `execute reboot`, then the job
  waits for the target build with a fresh uptime.
- **FGCP cluster:** the cluster upgrades itself from the primary, secondaries first. On
  the executor source that is `execute restore image ftp` from the one-time server; on the
  fortimanager source it is a FortiManager upgrade task, whose percentage appears in
  `result.progress`. A cluster's staged partition only proves the image ahead of the
  window. The job then requires HA health OK and every original member in sync.

Prechecks refuse:

- a model outside `approved_models`;
- an image package for another model (`FGT_<model>-...`);
- a running version outside `allowed_source_versions`;
- a downgrade;
- for an upgrade, a cluster that is unhealthy or out of sync, or an address that is not
  the primary.

Immediately before activation the job rechecks that the build, the configuration and the
cluster sync are unchanged.

**Validation.**

- **System:** the target build, the same unit or cluster members, HA health and sync, and
  a comparison of `show` (non-default configuration) with the baseline. The comparison
  uses the IOS XE engine with FortiOS rules:
  - `#` header lines and `next` lines are ignored;
  - encrypted `ENC` values compare by presence;
  - multi-line quoted values such as certificates compare as one line;
  - firewall policy, route-map, access-list and `edit` entry order is kept.

  `config_policy` adds rules and sets how added and removed lines are reported.
- **Traffic:** with `restore_required`, interfaces that were up, IPsec tunnels that were up,
  Established BGP peers and Full OSPF neighbors must recover. Routes must stay at
  `min_route_percent`; sessions fail only an explicit `min_session_percent`.

Netmiko switches `config system console` output to `standard` for its sessions, and it
cannot switch it back under this executor. The job records the original setting and
restores `more` when it finishes.

Failures before activation end `failed`, leaving at most a staged alternate partition. From
activation on, a failure ends `recovery_required`. `result.rollback` records the previous
version, build and partition. A standalone unit keeps the previous image in the other
partition, so recovery is `execute set-next-reboot` back to it and a reboot.

FortiGate support is tested against simulated FortiGates and a simulated FortiManager only;
the one-time FTP server is exercised for real in the tests. No FortiGate or FortiManager has
run it. Lab acceptance is required before production use, especially for:

- the FortiOS confirmation prompts;
- `set-next-reboot` partition naming;
- `execute restore image` on a cluster primary;
- the FortiManager JSON-RPC payloads and task fields;
- multi-VDOM units, where the per-VDOM traffic reads are recorded as gaps.

## Generic SSH and HTTP jobs

```json
{"device":"192.0.2.10","commands":[{"command":"tmsh show sys version","timeout_seconds":60},{"command":"tmsh list sys provision","timeout_seconds":60}],"stop_on_error":true}
```

Submit to `/api/v1/ssh/jobs`. Results contain each command index, stdout, stderr,
exit code, elapsed seconds and authenticated profile. Nonzero shell exit is failure.
Network CLIs return `exit_code:null`, `completion:prompt`, and `cli_error` for
recognizable CLI rejection messages; this is not a full semantic check of output. `stop_on_error:false` continues
the sequence. Maximum 100 operations, 32 MiB command/job results and a configurable
`job_timeout` (default 7200 seconds). A lost/timeout command response is fenced,
not retried. Closing SSH cannot guarantee the command stopped on the device.

### Device types and command modes

`device_type` selects how SSH communicates; it does not translate command syntax.
Set it per request or on a device in `devices.json`. Requests override inventory,
and the API persists the resolved type when queuing. If neither supplies a type,
`linux` keeps the original shell behavior. There is no automatic platform probing;
for a switch submitted by IP alone, specify its type. F5 upgrade jobs already use
the dedicated F5 workflow and need no additional field.

| `device_type` | SSH behavior | Example command |
| --- | --- | --- |
| `linux` | Shell exec, process exit code | `uname -a` |
| `f5` | Bash shell exec, process exit code | `tmsh show sys version` |
| `cisco_ios` | Interactive IOS / IOS-XE CLI | `show version` |
| `cisco_nxos` | Interactive NX-OS CLI | `show version` |
| `arista_eos` | Interactive EOS CLI | `show version` |
| `fortinet` | Interactive FortiOS CLI (Netmiko sets console output to `standard`) | `get system status` |
| `paloalto_panos` | Interactive PAN-OS CLI, operational and configuration modes | `show system info` |
| `opengear` | Legacy Opengear Linux shell | `cat /etc/version` |

Discover supported types and modes through authenticated
`GET /api/v1/ssh/device-types`. Device inventory responses also include the type.
The F5 profile expects a bash-capable account, as the upgrade workflow does.

Palo Alto operational commands use the generic SSH endpoint too:

```json
{
  "device": "192.0.2.10",
  "device_type": "paloalto_panos",
  "commands": [{"command": "show system info", "mode": "exec"}]
}
```

Use `mode: config` for PAN-OS configuration commands. Generic SSH jobs do not
commit implicitly; include `commit` in config mode with an appropriate command
timeout when a commit is intended. PAN-OS upgrade endpoints remain separate.

```json
{
  "device": "192.0.2.30",
  "device_type": "cisco_ios",
  "commands": [
    {"command": "show version", "timeout_seconds": 60},
    {"command": "show interfaces status", "timeout_seconds": 60}
  ]
}
```

Network platforms use [Netmiko's platform drivers](https://github.com/ktbyers/netmiko)
to manage prompts and disable session paging. Send one line per command. To make
configuration changes, use `mode:config` on each configuration command:

```json
{
  "device": "192.0.2.30",
  "device_type": "cisco_ios",
  "commands": [
    {"command": "interface GigabitEthernet1/0/1", "mode": "config"},
    {"command": "description Application uplink", "mode": "config"},
    {"command": "show interfaces description", "mode": "exec"}
  ]
}
```

Configuration submode is preserved between configuration entries; switching to
`exec` exits configuration mode. No configuration save is implicit. Config mode
requests privilege elevation automatically. Use job-level `enable:true` for
privileged exec commands. The selected encrypted SSH credential may contain an
`enable_password`; it is encrypted and redacted like the login password. An
enable/authorization failure does not trigger credential replay. Login fallback
still tries eligible profiles when none are specified and reports all attempts.

Commands that require interactive confirmation or an additional dialogue are not
supported by this API. Use native noninteractive command variants. A timeout,
cancellation, or lost session stops dispatch and retains the recovery fence; it
never retries a potentially applied command. The central application remains
responsible for interpreting successful output and submitting remediation jobs.

Configure HTTPS targets in `NETOPS_HTTP_TARGETS_FILE` (see
`http-targets.example.json`). Each has a fixed HTTPS origin and an explicitly
read-only authentication probe. This probe is required even for GET jobs because
some device APIs perform operations through GET. TLS certificates are verified;
`ca_file` supports a private CA. Redirects and environment proxies are disabled.

For Panorama, provision an HTTP profile using `scheme:header`, `header:X-PAN-KEY`
and an encrypted API key in `token`. The example probe uses `type=version`.
Then submit this to `/http/jobs`:

```json
{"target":"panorama","requests":[{"method":"POST","path":"/api/","form":{"type":"op","target":"FIREWALL_SERIAL","cmd":"<show><system><info/></system></show>"}}]}
```

The probe selects a credential **before** sending an operation. An HTTP 401 or
Panorama authentication rejection can move to the next profile. Permission errors,
network failures, and ambiguous operation replies do not trigger credential replay.
The actual operation is sent once. Results include HTTP status, response body,
selected content/location/retry headers, duration and profile. HTTP 2xx determines
transport success; the main application must interpret vendor body errors.
Responses are bounded to 4 MiB each/32 MiB per job. Basic, bearer and named-header
credentials are supported. Use `params`, `form`, `json_body` or `body` as appropriate;
paths must remain relative to the configured target. Authentication belongs in
profiles rather than submitted headers. `parent_job_id` links follow-up jobs.

## Device trust: self-signed certificates and host keys

Devices usually present self-signed certificates. Firewall management APIs used by
PAN-OS executor uploads, and HTTP targets configured with `"tls": "pin"`, trust the
certificate an endpoint presents the **first** time and pin its SHA-256 fingerprint in
the job store (shared by every worker). Afterwards only that certificate is accepted.
The check runs during the TLS handshake, before any request, API key or password is
sent, so a changed certificate stops the job without exposing credentials. Set
`NETOPS_FIREWALL_CA_FILE` to verify firewall certificates against a CA instead.

SSH works the same way with `NETOPS_SSH_HOST_KEYS=pin`: a host missing from
`NETOPS_KNOWN_HOSTS` has its key pinned on first use and a different key is rejected.
Entries in the known_hosts file always take precedence. The default remains
`known_hosts`, which rejects unknown hosts.

### Changed SSH host keys

When a device presents an SSH host key other than the trusted one (its pin, or its
known_hosts entry), the connection stops before any credential is sent and the job
reports that the key changed. The executor records one alert per endpoint and
presented key. Set `NETOPS_ALERT_EMAIL` (up to 20 comma-separated addresses, with
the `NETOPS_SMTP_*` relay configured) to receive **one** email per new key: the
device, endpoint, poller, trusted and presented fingerprints, and the action to
take. Later jobs that hit the same key only update the alert's attempt count. The
alert closes when the key is trusted or the device presents its trusted key again;
a further change raises a new alert and email.

```http
GET /api/v1/host-keys/alerts?state=open
POST /api/v1/host-keys/alerts/{alert_id}/trust
```

`trust` pins exactly the fingerprint the alert reports (never whatever key the
device presents next) and is refused if the pin changed since the alert. For
`NETOPS_SSH_HOST_KEYS=known_hosts`, replace the host's entry in `NETOPS_KNOWN_HOSTS`
instead. Verify an unexpected change before trusting it: a different device or an
intercepting host may be answering.

After a certificate or host key is legitimately replaced, inspect the device, then
reset its pin; the next connection pins the new one:

```http
GET /api/v1/pins
DELETE /api/v1/pins/tls:192.0.2.10:443
DELETE /api/v1/pins/ssh:192.0.2.10:22
```

Pinning trusts the first connection. Make that first connection from the executor's
network, ideally during a preload, or pre-seed known_hosts where SSH keys are known.

### PAN-OS device API keys from saved credentials

Firewall management APIs can use an `http` profile with `scheme: keygen` instead of a
stored API key. At connection time the executor exchanges the saved username and
password for an API key (`type=keygen`, password in the POST body, never the URL),
uses it for that connection only and never stores it. A rejected login moves to the
next eligible profile and cools down for 60 seconds, as for other credentials:

```json
{"kind": "http", "scheme": "keygen", "username": "automation", "password": "SECRET", "targets": ["007951000123456", "198.51.100.20"]}
```

`targets` limits the profile to firewall serials or management addresses. Panorama
targets keep their stored `X-PAN-KEY` profile.

## Encrypted credentials and Ansible

Device credentials are encrypted in SQLite with authenticated Fernet encryption.
The independent keyring file is owner-only and configured by
`NETOPS_CREDENTIAL_KEY_FILE`. It contains one Fernet key per line; the first encrypts,
all can decrypt. Back up it separately from the database. This protects a stolen
DB copy, not a compromised remote/root account: the running service can decrypt.

Generate once with `netops-executor init-key /path/credentials.key`. Upsert profiles
using the API; GET returns only ID, kind, priority, enabled, revision and timestamp.
Identical PUTs do not bump revisions; changed secrets/metadata do. Omit profiles
from requests for automatic selection; `targets` can limit them to exact IPs or
inventory/HTTP target IDs. Disable a profile with a full PUT containing
`enabled:false`. Existing established sessions finish; reconnects read current
profile revisions without restarting workers.

Example credential bodies for `PUT /api/v1/credentials/PROFILE_ID`:

```json
{"kind":"ssh","username":"root","password":"SECRET","priority":20,"targets":["192.0.2.10"]}
```

```json
{"kind":"snmp","username":"reader","security_level":"authPriv","auth_protocol":"SHA256","auth_password":"SECRET_AT_LEAST_8_BYTES","priv_protocol":"AES","priv_password":"SECRET_AT_LEAST_8_BYTES"}
```

```json
{"kind":"snmp","version":"2c","community":"SECRET_COMMUNITY","targets":["192.0.2.0"]}
```

```json
{"kind":"http","scheme":"header","header":"X-PAN-KEY","token":"SECRET"}
```

```json
{"kind":"ucs","passphrase":"SECRET"}
```

SSH also accepts private-key PEM in `private_key` and its optional `passphrase`.
HTTP basic uses `scheme:basic`, `username`, `password`; bearer uses `token`.
`scheme:oauth2` holds an API client's ID and secret in `username` and `password` and
exchanges them for a bearer token (client-credentials grant) at `token_path`, default
`/api/oauth` as on ClearPass. The token stays in memory for that connection only.

```json
{"kind":"http","scheme":"oauth2","username":"netops-client","password":"SECRET","targets":["clearpass"]}
```
UCS encryption selects the first eligible passphrase profile, since archive
creation has no remote authentication test. A specified `ucs_credential`
restricts that choice. Unencrypted UCS must be explicitly requested.

Authentication fallbacks record profile ID, revision, target, protocol, phase,
time and outcome. `credential_summary.profiles_used`, `current_profile`, and
`multiple_profiles_used` distinguish successful credentials from rejected attempts.
The complete `credential_usage` history identifies TACACS before reboot and local
credentials afterward. Known secret strings are redacted from generic command
responses; treat arbitrary device output as sensitive regardless. Do not embed
secrets in commands or HTTP payloads, which are retained as job requests.

Only positive authentication rejection triggers fallback; transport/host-key/
permission failures do not. Rejected target/profile revisions cool down for
60 seconds, shared across workers. SNMP agents may silently discard bad digests;
a timeout alone cannot prove bad credentials and does not trigger guessing.
All eligible profiles are tried when no selection is specified. Pin a smaller
list per job or target when appropriate for device authentication policies.

For key rotation: atomically write an owner-only keyring containing **new key
first, old keys after it**; call `/credentials/rotate`; retain old keys until all
processes/backup recovery needs are accounted for, then remove them. Rotation
rewrites ciphertext transactionally without changing credential IDs or revisions.
Never overwrite the only key before rotating the database.

`deploy/ansible/deploy.yml` provisions Ubuntu 24.04/RHEL 9, systemd API/workers,
private directories, a key generated **only if missing**, and idempotent credential
upserts over the remote's loopback API. Supply `executor_api_token` and
`executor_credentials` from **Ansible Vault**, not plaintext repository variables.
Credential tasks have `no_log:true`; only the API token/key path is in service.env.

```yaml
# Encrypt this file with ansible-vault before storing it.
executor_api_token: REPLACE_WITH_RANDOM_TOKEN_AT_LEAST_32_CHARACTERS
executor_webhook_url: https://central.example/netops/webhook
executor_webhook_token: REPLACE_WITH_TOKEN_ISSUED_BY_THE_CENTRAL_APPLICATION
executor_environment:  # other NETOPS_* settings; service.env is rewritten on every run
  NETOPS_STAGING_ADDRESS: 192.0.2.5
executor_workers:      # workers per pool; see "Job queues and worker pools"
  priority: 4
  upgrade: 2
executor_credentials:
  ssh-tacacs:
    kind: ssh
    username: automation
    password: REPLACE_WITH_SECRET
    priority: 10
  ssh-local:
    kind: ssh
    username: root
    password: REPLACE_WITH_SECRET
    priority: 20
  ucs:
    kind: ucs
    passphrase: REPLACE_WITH_SECRET
  f5-admin-standard:
    kind: f5_admin
    password: REPLACE_WITH_EXPECTED_ADMIN_PASSWORD
    targets: [192.0.2.10, 192.0.2.11, 192.0.2.12]
```

```bash
ansible-playbook -i inventory deploy/ansible/deploy.yml -e @vault.yml --ask-vault-pass
```

Set `executor_devices`, `executor_http_targets`, and verified
`executor_known_hosts` for your environment. Existing workers drain before code
updates; new workers start after credential provisioning. The playbook does not
set up your external TLS proxy. To change credentials without redeploying code,
use the same `ansible.builtin.uri` PUT task with `no_log:true`; full replacements
are idempotent. Rebuilt remotes can generate a fresh key and repopulate credentials
from Vault, but lost job/backup volumes cannot reconstruct rollback history.

Legacy inventory references (`password_env`, `key_file`, `key_passphrase_env`,
`ucs_passphrase_env`) and SNMP profile files remain supported for migration.
Once encrypted profiles of a protocol exist, automatic selection uses them.
Explicit legacy SNMP `profile` can still select a configured environment profile.
New deployments should use encrypted profiles.

## SNMP walks

Submit an IPv4/IPv6 address with numeric OID subtrees (`oids`) and/or exact
instances (`get_oids`) to `/snmp/walks`:

```json
{"device_ip":"192.0.2.10","oids":["1.3.6.1.2.1.2.2","1.3.6.1.4.1.3375"],"get_oids":["1.3.6.1.2.1.1.5.0","1.3.6.1.2.1.1.3.0"]}
```

`credential_profiles` optionally restricts selection of saved profiles.

**Credentials in the request.** Send `credentials` to try specific SNMP credentials
first, in the order given, before any saved or configured profile:

```json
{
  "device_ip": "192.0.2.10",
  "oids": ["1.3.6.1.2.1.1"],
  "credentials": [
    {"version": "2c", "community": "REPLACE_WITH_COMMUNITY"},
    {
      "version": "3",
      "username": "netops",
      "auth_protocol": "SHA256",
      "auth_password": "REPLACE_WITH_AUTH_PASSPHRASE",
      "priv_protocol": "AES256C",
      "priv_password": "REPLACE_WITH_PRIV_PASSPHRASE"
    }
  ]
}
```

| Field | Values |
| --- | --- |
| `version` | `1`, `2c` or `3` (`v1`, `v2`, `v2c`, `v3` and numbers are accepted) |
| `community` | v1/v2c only, 1-256 bytes |
| `username` | v3 USM user, up to 32 bytes |
| `security_level` | v3 `noAuthNoPriv`, `authNoPriv` or `authPriv`. Omitted, it follows the passphrases given |
| `auth_protocol`, `auth_password` | `MD5`, `SHA`, `SHA224`, `SHA256`, `SHA384`, `SHA512`; passphrase 8-256 bytes |
| `priv_protocol`, `priv_password` | `DES`, `3DES`, `AES` (AES-128), `AES192`, `AES256`, `AES192C`, `AES256C`; passphrase 8-256 bytes |
| `context_name` | v3 context, up to 32 bytes |

For AES-192 and AES-256 the key extension must match the device. `AES192` and
`AES256` use the standard one (net-snmp's default). `AES192C` and `AES256C` use the
one Cisco devices implement, which net-snmp calls AES-192-C/AES-256-C. A Cisco
device configured with `priv aes 256` therefore needs `AES256C`. A mismatch shows up
as a rejected or unanswered credential.

- Up to 10 credentials. A credential that is rejected or gets no answer moves on to
  the next one, then to the saved profiles. `use_profiles: false` tries only the
  request's credentials.
- They are encrypted with the credential keyring (`NETOPS_CREDENTIAL_KEY_FILE`, or
  the request gets 409), held apart from the job, and erased when it finishes. The
  stored request keeps only `credential_count`.
- The job result shows what was sent, with the community and passphrases masked to
  their first three characters (one character for a secret shorter than eight, so
  a short community is not given away), followed by a fixed `*****`:

  ```json
  "request_credentials": [
    {"id": "request:1", "version": "2c", "community": "pub*****"},
    {"id": "request:2", "version": "3", "username": "netops", "security_level": "authPriv",
     "auth_protocol": "SHA256", "auth_password": "Aut*****",
     "priv_protocol": "AES256C", "priv_password": "Pri*****"}
  ]
  ```

  This is in the job record, so webhooks and the API show it too. The full values
  never are.
- `credential_usage` reports each one's outcome under the same `request:1`,
  `request:2` IDs. They never get the 60-second cooldown that a rejected saved
  profile does.
- An `Idempotency-Key` replay with the same credentials returns the original job;
  different credentials return 409.
- SNMPv1 has no GETBULK, so a v1 credential always walks with GETNEXT.

**Saved profiles** (`PUT /api/v1/credentials/{profile}` with `kind: snmp`) take the
same `version`, `community`, `auth_protocol` and `priv_protocol` values; a profile
without `version` is v3, and one without `priv_protocol` is AES-128 as before.
Configured `snmp-profiles.json` entries remain v3 with AES-128. Credentials never
appear in walk job requests.

Walks run one root at a time and stop at the subtree boundary. `walk_mode` chooses
the request type:

| `walk_mode` | Behavior |
| --- | --- |
| `auto` (default) | GETBULK with `max_repetitions` rows per round trip (default 25, 1–100). A `tooBig` reply or a mid-walk timeout halves it; at 1, or when the agent rejects GETBULK (Report PDU or PDU error) or never answers the first GETBULK, the walk switches to GETNEXT |
| `bulk` | GETBULK only; `tooBig` and mid-walk timeouts still halve `max_repetitions`, but there is no GETNEXT fallback |
| `next` | GETNEXT only, one row per round trip |

A reduction or fallback applies to the rest of the job, and each retry resumes
after the last committed row, so nothing is duplicated or skipped. A dead agent
costs one extra GETNEXT attempt, not a full halving sequence. `request_interval`
(0–10 seconds, default 0) paces requests for agents that rate-limit. The result's
`walk` object reports the final `method`, `max_repetitions`, request count, and each
fallback with its reason and root; resubmit with a lower `max_repetitions` or
`walk_mode: next` if a device needed one.

`get_oids` (up to 256) are read with GET, ten per request; a `tooBig` reply splits
the batch. Each entry in `result.gets` ends `succeeded` (one row, `root_oid` is the
requested OID) or `missing` (noSuchObject/noSuchInstance); missing does not fail the
job. A walk root whose subtree is empty is read with GET, as net-snmp `snmpwalk`
does, so a scalar instance such as `1.3.6.1.2.1.1.5.0` can also be passed in
`oids`; that root is marked `scalar`. Roots can overlap; results retain `root_oid`.
An accessible empty subtree succeeds, but SNMP cannot distinguish absent data
from data hidden by the agent's access controls.

Poll the job and `/snmp/walks/{id}/results?after=0&limit=500`. Rows contain
`seq,root_oid,oid,type,value,encoding`; the page contains `finished`, `has_more`
and `next_cursor`. Advance `after` to `next_cursor`. Stop only when `finished`
is true **and** `has_more` is false. Empty live pages require continued polling.
Octet strings are base64; integers/counters and other textual values are strings
to preserve precision. IP addresses are dotted text.

Bounds: up to 64 roots and 256 GET OIDs (at least one OID for a plain walk); port 161 default; per-request timeout 2 seconds (0.1–30),
retries 1 (0–5); job timeout 300 seconds (1–3600); maximum rows 10000
(1–100000). A fixed 16 MiB result limit also applies. Limits/timeouts fail the job
with partial results retained. Authentication fallback is allowed before a root
produces data; partial roots are never replayed with another identity.

Saved SNMP profiles are tried in `priority` order until one works. A profile moves on
to the next when the agent rejects it (unknown user, wrong digest, decryption error),
and also when the agent **never answers** it: many agents silently drop requests
from a user they do not know or their access list refuses. Silence counts as a
credential problem only until the agent has answered once in the job. After that, a
timeout is a network or agent problem and fails the operation as before. An
unanswered profile is recorded as `no_response` in `credential_usage` and gets no
cooldown. When no profile gets an answer, the job reports
`no SNMP response with any eligible credential (request timed out)` and does not
ask again for later roots. Each extra profile costs up to `timeout` × (`retries` + 1)
per request, so an unreachable device takes a little longer to fail. A request that
names a file-based `profile`, or lists `credential_profiles`, tries only those.

Walks to the same IP/port serialize; SNMP reads may overlap upgrades and observe
transitional state. Stale SNMP workers fail and release their read reservations.
Cancellation retains committed rows. Job/result retention is manual.

### Basic NetBox discovery

Supply a site in the same job to collect device identity and sync it to NetBox.
The executor makes the identity reads automatically. Any requested walk or GET
results are still available through the usual endpoints.

```json
{"device_ip":"192.0.2.10","site":"Sydney","poller_instance":"checkmk-au"}
```

Set `NETOPS_NETBOX_URL` to the base NetBox URL (without `/api/`) and set
`NETOPS_NETBOX_TOKEN` to a write-enabled API token. Use HTTPS for remote URLs.
Set `NETOPS_NETBOX_CA_FILE` if the executor needs a private CA.
`NETOPS_POLLER_INSTANCE` supplies the default when the request omits
`poller_instance`. Native Ansible installs can set these in
`executor_environment`. The URL and token are executor settings.

A polled IP is unique within one poller, but pollers in other networks can reach
other devices at the same IP, so NetBox can hold the same address more than once.
Discovery therefore finds the device by its poller tag and `snmp_discovery_ip`
custom field, whatever its name, so a renamed device keeps its record. Every device
a poller creates, seeds from manual data or adopts records that poller in the
`discovery_poller` custom field.

Otherwise discovery looks for a device with the same name and polled IP (its
`snmp_discovery_ip` or primary IP). A device that holds only manual data, created
by hand in NetBox or seeded from manual data (for example for a whole region before
the right poller is known), moves to the first poller that **successfully** polls
it. The device gets that poller's tag and `discovery_poller`, loses the previous
owner's tag so the regional poller stops matching it, and the job reports
`result.discovery.netbox_takeover` with the previous poller. Another poller's
failed run that only seeds manual data does not take it. A device any poller has
successfully polled (`discovered` tag or `inventory_poll_status` polled) stays with
that poller; another poller with the same name and IP gets its own record. A
successful poll replaces manually seeded values. The
executor creates missing sites and poller tags, reuses a matching manufacturer
and model or part number from the device type catalog, and creates a basic
device type when no match exists. It tags new devices `discovered` and sets a
functional role when it recognizes the product family: Switch, Router,
Firewall, Load Balancer, Console Server, Wireless Controller, Wireless AP,
Network Access Control (ClearPass), DNS/DHCP (Infoblox), or Proxy (Blue Coat).
It uses Unclassified when the model is ambiguous.
The next poll moves devices with the old `SNMP discovered` role to this scheme.
For other existing devices, discovery preserves their assigned role and adds
only the poller tag. The name `discovered` is reserved for discovery provenance.
Serial numbers go in the native serial field and running versions in
the `software_version` custom field. When the NetBox Lifecycle plugin is
available, the executor also reports the running version for devices with a
platform. Lifecycle links the device to a reusable Software Version object
that can be approved in **Lifecycle → Software Standards**. A standard can
approve multiple versions for a device type or platform. See the result on the
device or in **Lifecycle → Compliance Report**. The executor token needs add
and change permissions on Lifecycle's Device Software model for this step.
F5 discovery reads the base registration key, active modules, license expiration,
and service-check date from the same SSH response. It creates or updates a
Lifecycle License Entitlement and a License Assignment linked to the discovered
device. The full registration key is stored in the entitlement's Reference
field. Module names, reported dates, and the verification time are stored on
the assignment. Both records receive the poller and discovered tags. Rescans
reuse the same records, preserve purchased seat counts and vault references,
and migrate an existing linked support-serial reference to the full key.
The NetBox token needs view, add, and change permissions on License Entitlement
and License Assignment. The existing plugin APIs support this operation.

The job reports the write separately under
`result.discovery.license_inventory`, including its status, entitlement ID,
assignment ID, module count, and reported expiration. Plugin permission or API
failures produce `completed_with_warnings` after the device update succeeds.
Registration keys remain outside the persisted discovery job result and diagnostic
output.

For F5 BIG-IP Virtual Edition, discovery uses the last seven characters of the
base registration key as the serial. The same discovery job runs the read-only
`show /sys license` command over SSH. An `f5` entry with the polled IP as its
`host` supplies its configured SSH connection settings. When that entry is absent,
including when `devices.json` is empty, discovery uses enabled saved `ssh`
credential profiles that may be sent to a discovered host (see **SSH credentials
for discovered hosts**). The existing known-hosts or host-key pinning policy
applies to this connection. `enrich_ssh: false` skips this lookup too.
Before reading the license, the executor probes the authenticated connection to
identify native TMSH or bash. It sends `show /sys license` to native TMSH and
`tmsh -q -c 'show /sys license'` to bash. Detection is cached for that connection
and cleared on reconnect, and later tmsh commands on a native TMSH connection are
sent unwrapped too. Operations that pass a secret on standard input need bash and
fail clearly on a TMSH account, and F5 upgrades refuse a TMSH account before any
change. A successful lookup includes `license_lookup.shell`. Unrecognized shells
report redacted probe diagnostics.

When SSH is unavailable, discovery falls back to the chassis serial SNMP reports.
`result.discovery.serial_source` is `license` or `snmp`.
`result.discovery.license_lookup` reports its `status`, connection `source`
(`inventory` or `discovery`), and a `reason` when the lookup is skipped or fails.
Failed license commands include `license_lookup.diagnostics` with the command,
exit code, stdout, and stderr. Output is limited to 4096 characters per stream,
with saved SSH credentials and registration keys redacted. These details are
available in the job result JSON for troubleshooting shell and permission errors.
A skipped lookup reports missing eligible SSH profiles or ambiguous inventory
entries. Credential-store, SSH, or license-read failures complete the job with
warnings. The SNMP
serial fills an empty NetBox serial but never replaces one NetBox already has, so
a recorded license serial is not swapped for the chassis serial when SSH is
unavailable; a license serial does replace an earlier SNMP serial. Discovery fills an unset NetBox platform
when it identifies the OS family, such as Cisco IOS, Cisco IOS-XE, or Cisco NX-OS.
It preserves an existing platform assignment. When SNMP identifies the interface
for a polled IPv4 address, discovery assigns the IP to that interface and sets it
as primary. It uses the reported subnet prefix when available and falls back to
/32 when the prefix is unavailable. The fallback is marked with
`management_ip.prefix_source: "host"` and preserves a subnet already recorded
on the matching NetBox IP. A later successful subnet lookup updates a newly
created /32 address. IPv6 assignment requires the interface and reported prefix. It reuses a matching interface
or creates it with type Other, in the interface's NetBox VRF. It reuses the IP
record already assigned to this device (moving it from another of the device's
interfaces after a rename), or claims an unassigned record that carries the poller
tag or is the address's only record. A record assigned to another device belongs to
that device's poller and is never moved: discovery creates this device's own record,
tagged with the poller. If NetBox enforces unique IPs in that VRF and refuses the
duplicate, the job reports it; give each poller's network its own VRF.
When the IPv4 interface cannot be identified, discovery reuses this device's
existing assignment for the polled IP. If no assignment exists, it creates
`discovery-management` with type Other and a description identifying it as a
discovery placeholder, assigns the polled IP as /32, and sets it as primary.
The result marks this with `management_ip.interface_source: "placeholder"`.
A later scan that identifies the real interface moves the same IP record to it.
The result uses `interface_source: "netbox"` when it reuses an existing assignment.
 The `result.discovery.management_ip_lookup` object reports the
SNMP context and each address/interface query, including returned values and query
errors. Its status is `warning` when no usable interface address can be resolved.
If a combined query fails, discovery reads its objects individually so an
unsupported optional object cannot discard a valid interface name or address row.
This device's own IP record is reused in whatever VRF it was recorded, so an
address whose VRF differs from its interface's is not duplicated. If NetBox refuses
the IP assignment, `result.discovery.management_ip_sync` reports the error, the job
completes with warnings, and licenses, enrichment and the Lifecycle observation
still run. NetBox requires unique device names within each site and tenant, so a
device with the same name in that scope from another poller or address reports a
conflict.

Cisco StackWise discovery joins present switch rows to their ENTITY-MIB chassis
records. A stack gets a NetBox virtual chassis and one device per switch.
The first scan uses the elected active switch as the management record, named
with the SNMP hostname. Other switches use `<hostname>-<member ID>` and get
their own model, serial, and reported software version. Discovery assigns
the polled IP only to the hostname record. Subsequent elections keep that
management record and its IP stable. Provisioned slots and modules are skipped.
Members are matched to NetBox records by serial. When a switch reports a
different member number, its record is renamed and moved to match, so its
history stays with the hardware; swapped numbers are handled. When a member
number is in use by different hardware, the old record is retired: it is
renamed `<name>-decom-<old serial>`, set to Decommissioning, and taken out of
the virtual chassis, and the new switch gets a new record with the member's
name. (NetBox requires device names to be unique per site and tenant whatever
the status, so the retired record cannot keep the name.) If the management
switch is replaced, the new hardware in its slot takes over the hostname, the
polled IP, and the chassis master role, and the old record also loses its
primary IP and `snmp_discovery_ip`. If a switch the stack already knows takes
the management switch's slot, discovery stops for review. A retired name
already in use gets the record ID appended. `result.discovery.stack_inventory`
lists the `retired` and `renumbered` records. Discovery retains existing
members when an agent stops reporting them and nothing else takes their
number.

Vendor identity comes from ENTITY-MIB where the device fills it in, and from the
vendor's own MIB otherwise. Discovery reads model, serial, version and platform
for Cisco (IOS, IOS-XE, IOS-XR, NX-OS, ASA; IOS-XE written as `17.12.6` for
standalone switches and every stack member alike, without the release-train name
or zero padding that ENTITY-MIB reports, such as `Dublin 17.12.06`), Arista EOS, Juniper Junos
(including SRX chassis-cluster primaries), Palo Alto PAN-OS, Fortinet FortiOS,
FortiManager and FortiAnalyzer (version written as `7.4.11 build2829`), F5 TMOS,
Check Point Gaia (version written as `R81.20 Take 89`), Infoblox NIOS, Blue Coat
SGOS (version written as `7.4.14.1`), Opengear, Aruba Mobility controllers
(ArubaOS), and Aruba ClearPass. Lifecycle compares the reported version text
exactly, so approve versions in a standard in these forms. The vendor OIDs were checked against each vendor's MIB by the
snmp-inventory scanner in jtklabs/Netbox (`scripts/snmp-inventory/docs/OID-SOURCES.md`).
`tests/lab/snmp_discovery` polls a simulated device for each of these except
Cisco IOS-XR, NX-OS and ASA, and checks every NetBox record it writes.

An ArubaOS Mobility controller also reports the access points it terminates
(WLSX-WLAN-MIB `wlsxWlanAPTable`), which are usually not pollable themselves.
Discovery creates or updates one NetBox device per AP with role Wireless AP,
the controller's manufacturer and platform, the AP's model and serial, and an
`AP group <name>` description. The `software_version` custom field holds the
AP's reported image, or the controller's when the AP row has none. The
`wireless_controller` device custom field links each AP to the controller that
last reported it. APs are matched by serial first, so a renamed AP keeps its
record, and then by name at the controller's site. A new AP is created at the
controller's site and later site moves are kept. A down AP with no serial is a
stale controller entry and is skipped. APs the controller stops reporting are
left in NetBox. `result.discovery.access_point_inventory` reports the count
and each AP's result. A conflict on one AP finishes the job with warnings
without stopping the others.

The token needs view/add access for sites, manufacturers, device types,
device roles, platforms, tags, interfaces, and device custom fields (text, and
the `wireless_controller` device object field), plus view/add/change access for
devices, IP addresses, and Cisco virtual chassis.
`result.discovery` reports the collected facts, missing fields,
and whether NetBox created, updated, or already had the device. Name,
manufacturer, and model are required to write a device. If the agent omits a
serial number or software version, the job records a warning and preserves
any existing value. A failed NetBox sync leaves the SNMP results available. `result.discovery.software_inventory`
reports the Lifecycle write separately. A missing Lifecycle endpoint is optional.
Other reporting failures finish with warnings after the device inventory sync.

## Prometheus and Grafana job metrics

The authenticated `GET /metrics` endpoint exposes Prometheus metrics. Set
`NETOPS_METRICS_TOKEN` (32+ characters, different from the API token) and scrape
with it: it opens `/metrics` only, so the Prometheus server never holds a token that
can run device jobs or change credentials. The API token still works for existing
scrapers. Finished jobs are folded into running totals, so a scrape reads only
unfinished and newly finished jobs, however long the history; counters stay
monotonic. A job resumed after a review gate counts its queue wait from the
operator's complete, and jobs held by an earlier batch wave are not counted as due. Set `NETOPS_POLLER_INSTANCE` to the
collecting instance name, such as `checkmk-us`. Prometheus also supplies its
normal `instance` target label.

Import `deploy/grafana/netops-executor.json` into Grafana and select a Prometheus
data source. It includes filters for poller, instance, queue, job type, and result,
with charts for completion rates, backlog, queue wait, runtime, running-job age,
and worker availability by release. Duration and queue-wait charts use the poller,
instance, queue, and job-type filters.

Use `deploy/prometheus/netops-executor.yml` as a scrape example. Replace the
target hostname and point `credentials_file` at a file holding
`NETOPS_METRICS_TOKEN` on the Prometheus server. If the executor is published under a prefix, set
`metrics_path` to that prefix followed by `/metrics`, such as
`/netops-executor/metrics`. Historical charts become available as Prometheus
collects samples.

| Metric | Meaning |
|---|---|
| `netops_jobs_submitted_total` | Unique submitted jobs, labelled by their original queue and job type |
| `netops_jobs_completed_total` | Unique jobs reaching their first terminal result, labelled by completion queue, job type, status and result |
| `netops_jobs_current` | Current queued, running, review and recovery counts |
| `netops_job_duration_seconds` | Histogram from admitted start to first completion, including review time |
| `netops_job_queue_wait_seconds` | Histogram of wait before admitted start, excluding a future scheduled start |
| `netops_queue_jobs` | Due and future-scheduled backlog |
| `netops_queue_oldest_due_wait_seconds` | Longest due queue wait |
| `netops_running_job_age_seconds` | Longest running job age per queue and type |
| `netops_workers_online`, `netops_workers_busy` | Online and busy workers by primary pool and running release |
| `netops_executor_build_info` | API release and configured poller identity |

Results distinguish `pass`, `warning`, `fail`, `cancelled`, `expired`,
`manual`, and `resolved` (releases before 0.40.0). A job entering recovery is
counted as a failure at that time; a later operator action keeps that original
completion result. A manually completed job is counted as manual. Jobs cancelled or expired
before starting have completion counts and no runtime observation.

The observations live in the existing SQLite database, so counters survive API
and worker restarts and remain stable across repeated scrapes. They also retain
counts when an old job record is removed. Existing jobs are backfilled once from
their recorded queue, status, start and update timestamps. For those older jobs,
the completion timestamp is the recorded latest update and status at installation.
The export contains aggregate labels and values.

Example queries for Grafana use PromQL.

```promql
sum by (queue, job_type, result) (
  increase(netops_jobs_completed_total[$__range])
)

sum by (queue, state) (netops_queue_jobs)

histogram_quantile(
  0.95,
  sum by (queue, le) (
    rate(netops_job_duration_seconds_bucket[$__rate_interval])
  )
)
```

## Deployment and CLI

Production remotes are native installs on **Ubuntu 24.04** or **RHEL 9**, run by
systemd. Docker Compose is kept for local testing only.

### Native install (Ubuntu 24.04, RHEL 9)

`deploy/ansible/deploy.yml` is the supported install and upgrade path; its variables
are under "Encrypted credentials and Ansible". It installs Python (Ubuntu's 3.12, or
`python3.11` on RHEL 9) and Nmap from the OS repositories, creates the
`netopsexecutor` system account, copies the code to `/opt/netops-executor`, builds a
virtual environment there from the pinned `requirements.lock` (the host needs PyPI
or a pip mirror), writes `/etc/netops-executor/service.env` and the inventories,
generates the credential key only if it is missing, and starts the units in
`deploy/`. Re-running it upgrades in place: running workers drain first (each
finishes its job; `TimeoutStopSec=2h`), and instances removed from
`executor_workers` are stopped and disabled. `service.env` is rewritten on every run,
so put other `NETOPS_*` settings in `executor_environment`.

| Path | Contents |
| --- | --- |
| `/opt/netops-executor` | Code and `.venv` |
| `/etc/netops-executor` | `service.env`, `devices.json`, `http-targets.json`, `known_hosts`, `credentials.key` (all 0600) |
| `/var/lib/netops-executor` | `jobs.sqlite3` and its WAL files; back up together with `credentials.key` |
| `/var/backups/netops-executor` | UCS and configuration backups |
| `/srv/f5-images` | Image cache |

Without Ansible, the same steps by hand:

```bash
sudo apt-get install -y python3 python3-venv nmap      # Ubuntu 24.04
sudo dnf install -y python3.11 nmap                    # RHEL 9
sudo useradd --system --no-create-home --shell /usr/sbin/nologin netopsexecutor
sudo install -d -m 0700 -o netopsexecutor -g netopsexecutor /opt/netops-executor \
  /etc/netops-executor /var/lib/netops-executor /var/backups/netops-executor /srv/f5-images
sudo cp -r netops_executor pyproject.toml requirements.lock /opt/netops-executor/
sudo python3 -m venv /opt/netops-executor/.venv        # python3.11 on RHEL 9
sudo /opt/netops-executor/.venv/bin/python -m pip install -r /opt/netops-executor/requirements.lock
sudo /opt/netops-executor/.venv/bin/python -m pip install --no-deps /opt/netops-executor
sudo -u netopsexecutor /opt/netops-executor/.venv/bin/netops-executor init-key /etc/netops-executor/credentials.key
# Create service.env from deploy/service.env.example, plus devices.json, http-targets.json
# and a verified known_hosts, all owned by netopsexecutor with mode 0600.
sudo cp deploy/netops-executor-api.service 'deploy/netops-executor-worker@.service' /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netops-executor-api netops-executor-worker@priority-{1,2} netops-executor-worker@upgrade-1
```

To upgrade by hand, stop the workers (they drain) and the API, copy the new code,
repeat both `pip install` steps with `--force-reinstall` on the second, and start
them again. The API and every worker must use the same paths and user.

The API listens on `127.0.0.1:8080`. Publish it to the central application through
an HTTPS reverse proxy: `deploy/apache-netops-executor.conf` is a tested Apache
httpd 2.4 configuration that serves it under `https://<server>/netops-executor/`
with `NETOPS_ROOT_PATH=/netops-executor`, so `/docs` and batch `status_url` values
carry the prefix (the console already uses relative links). The proxy may strip the
prefix or pass it through, and direct requests to the listener (health checks, the
CLI on the host) keep working without it. On RHEL 9 with SELinux enforcing, Apache
may need `setsebool -P httpd_can_network_connect 1` to reach the local listener.
FortiGate preloads listen on `NETOPS_STAGING_PORTS` (default 2121-2140) at
`NETOPS_STAGING_ADDRESS`; RHEL 9 enables firewalld by default, so open them there
(`firewall-cmd --permanent --add-port=2121-2140/tcp && firewall-cmd --reload`).

### Docker (local testing)

The image is built on Ubuntu 24.04 with its Python 3.12 and Nmap packages and runs
from `/opt/venv` as UID 10001. From this directory:

```bash
cp .env.example .env
mkdir -p config images
printf '[]\n' > config/devices.json
cp http-targets.example.json config/http-targets.json
# Populate token in .env, target configuration and VERIFIED config/known_hosts.
# Generate config/credentials.key once using the installed CLI, or the image:
docker compose build
docker compose run --rm --no-deps --user "$(id -u):$(id -g)" \
  -v "$PWD/config:/key-output:z" api netops-executor init-key /key-output/credentials.key
# Set private key/config ownership to container UID 10001; never world-readable.
# Also grant UID 10001 write access to images/ for the cache.
chmod 600 .env
# Pool sizes come from NETOPS_PRIORITY_WORKERS and NETOPS_UPGRADE_WORKERS in .env.
# --remove-orphans removes the single "worker" service of releases before 0.15.
docker compose up -d --remove-orphans
```

Compose keeps `data` and `backups` in named volumes; do not use `down -v` if job
history is needed. SELinux mounts use `:z` for sharing.

### CLI

SSH uses verified known_hosts and rejects unknown/changed keys. The device account
needs bash, SFTP, tmsh administrator rights and filesystem access for images/UCS;
no implicit sudo or restricted-shell bypass is attempted. Use canonical inventory
addresses and do not change identities/lock groups while jobs are active.

```bash
netops-executor plan --device 192.0.2.10 --install --images images.json \
  --allowed-source-version 16.1.5 --no-reboot
netops-executor request --kind batch --file batch.json --idempotency-key change123
netops-executor request --kind ssh --file commands.json
netops-executor request --kind http --file requests.json
netops-executor request --kind snmp --file walk.json
netops-executor request --kind panos-batch --file panos-batch.json --idempotency-key change456
netops-executor request --kind panos --file panos-upgrade.json
netops-executor request --kind eos-batch --file eos-batch.json --idempotency-key change789
netops-executor request --kind eos --file eos-upgrade.json
netops-executor request --kind iosxe-batch --file iosxe-batch.json --idempotency-key change790
netops-executor request --kind iosxe --file iosxe-upgrade.json
netops-executor request --kind iosxe-config-compare --file before-after.json
netops-executor request --kind ios-batch --file c2960x-batch.json --idempotency-key change791
netops-executor request --kind fortigate-batch --file fortigate-batch.json --idempotency-key change792
netops-executor credential-put ssh-local --file -       # JSON from stdin
netops-executor job JOB_UUID
netops-executor batch BATCH_UUID
netops-executor complete JOB_UUID --operator jason --reason 'Application traffic verified'
netops-executor fail JOB_UUID --operator jason --reason 'Device inspected; left on old image'
netops-executor cancel JOB_UUID
netops-executor cancel BATCH_UUID --batch --operator jason --reason 'Window closed'
netops-executor rollback JOB_UUID --idempotency-key change123-rollback
```

Use `request --file -` for stdin. Flat upgrade options have named CLI flags;
JSON exposes every advanced policy. Set `NETOPS_API_URL`/`NETOPS_API_TOKEN` in `.env`
or use `--url`/`--env-file`. Secrets are never command-line credential arguments.

## Verification and platform scope

Tests cover SQLite concurrency and wave barriers, credential encryption/rotation,
fallback/audit, cancellation, manual continuation without replay, HA active-first
handoff, HTTP operation fencing, image/config/drain/rollback sequencing, synthetic
F5 parsers, and real SNMP v1/v2c/v3 loopback exchanges. Run:

```bash
pip install -e '.[test]'
pytest -q
ruff check .
ruff format --check .
node --check netops_executor/static/app.js
```

Prevalidation, HA discovery and reservations, traffic ownership, peer health,
validation sampling and virtual-address disable/enable were exercised against
BIG-IP VE 17.5.1.9/17.5.1.10 lab units. Installation, reboot and rollback were not.
Real-appliance acceptance on your exact TMOS versions is still required. Supported
scope is single-system BIG-IP appliances/VE and verified two-member active/standby
pairs. F5OS, VIPRION slot orchestration, vCMP hosts, active-active traffic groups
and multi-host shared queues are not implemented. Unrecognized critical device
output fails closed. The WAF traffic gate requires the configured log adapter or
manual acceptance; it does not assume a universal SSH request-log interface.

PAN-OS upgrades are tested against a simulated Panorama and firewalls, and partly
against a PA-VM 12.1.6 active/passive lab pair without a Panorama using
`tests/lab/panos_direct.py`. That harness runs the real runner and sends every
proxied request straight to the firewall's XML API; only Panorama's own commands are
emulated. Lab-verified on 12.1.6: prechecks, HA state parsing (including disabled
config sync), traffic baselines, running config and tech support export, HA election
set and commit, the standby-first suspend, functional, failover and validation
sequence, image import and staging of 12.2.2, an executor preload (`software_source: executor`)
that uploaded 1.7 GB in about two minutes with live byte progress, survived the
firewall's HTTP 504 and confirmed the image by SHA-256 about 16 minutes later while the
other member was skipped as already staged, and an install refused by the firewall
(unlicensed VM: "Base license is not valid") returning the suspended standby to
service and failing cleanly, and a same-version reboot of a suspended standby, which
showed that PAN-OS 12.1.6 returns a suspended member to service (passive) after a
reboot. Not yet verified on real devices: Panorama's device list fields, the batch
software commands (taken from published community automation rather than the API
reference), the `target` relay itself, install and reboot on a newer image,
suspending a member after failed validation, active/active state names and the F5 drain against a real
BIG-IP. A successful install needs licensed firewalls. Lab acceptance through a
real Panorama is required before production use. Supported scope is standalone
firewalls and active/passive or active/active pairs managed by one Panorama. Firewall
clusters, Advanced Routing Engine route comparison and automatic downgrade are not
implemented.

Command references: [virtual addresses](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/ltm/ltm_virtual-address.html),
[UCS](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/sys/sys_ucs.html),
[software installation](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/sys/sys_software_image.html),
[volumes](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/sys/sys_software_volume.html),
[traffic groups](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/cm/cm_traffic-group.html).

## Updating from f5-upgrade

Version 0.4 renames the directory to `services/netops-executor`, the Python package
to `netops_executor`, the executable/image to `netops-executor`, and units to
`netops-executor-api` / `netops-executor-worker@N`. The old `f5-upgrade` executable
remains an alias. Use `NETOPS_*` environment names; legacy `F5_*` names still work
when the corresponding new name is absent. API URLs, job IDs, SQLite tables,
credential encryption format and reservation keys are unchanged.

Before updating, stop/drain every old worker and the API. Preserve the database
(including WAL files if present), backups and encryption key together. Never run
old and new workers concurrently against separate databases for the same devices.

The Ansible playbook drains/disables both sets of units, moves legacy `/etc`,
`/var/lib` and `/var/backups/f5-upgrade` directories to `netops-executor`, preserves
the encryption key, and refuses to overwrite an existing destination store. It
leaves an `/etc/f5-upgrade` compatibility symlink for inventory key paths. Supply
the same inventory and credential variables on redeploy. Legacy application files
and the disabled service account can be removed after verification.

Compose retains the historical default project name `f5-upgrade` so directory
renaming does not silently allocate empty data/backup volumes. If your deployment
uses a custom project name, keep it with `docker compose -p YOUR_EXISTING_PROJECT`
or `NETOPS_COMPOSE_PROJECT`. Stop the old stack without `--volumes`, copy its
`.env`, `config` and `images` directories into the new service directory, and
rebuild/start with the same project name. New installations may set
`NETOPS_COMPOSE_PROJECT=netops-executor`. UID 10001 is unchanged. Host installations
can retain old storage paths through environment variables; update all unit
paths together if moving them. Reinstall into a clean virtual environment so
obsolete Python package entry points cannot select old code.

### Discovery identity rules and manual fallback

An SNMP discovery request can supply `manual_fallback` with `name`, `manufacturer`,
`model`, `platform`, `serial`, and `software_version`. Each value fills only a blank
reading. It never replaces a value returned by discovery. For example:

```json
{
  "device_ip": "192.0.2.58",
  "site": "Lab",
  "poller_instance": "checkmk-us",
  "manual_fallback": {
    "name": "lab-srx5800",
    "manufacturer": "Juniper",
    "model": "SRX5800",
    "platform": "Junos"
  }
}
```

Even if the SNMP poll fails, a complete manual name/manufacturer/model can seed
NetBox. The **job remains failed**. A newly seeded device has status Planned,
the poller tag, a primary host address on an Other interface, and **no discovered
tag**. A later successful scan updates the same record and adds `discovered`.
Previously discovered devices keep their historical discovered tag through a
failed poll. Manual serial/model/software values do not replace existing NetBox
values. Partial identity uses warnings. No manual-data tag is added; the JSON
custom field `inventory_field_sources` records each value's origin and
`inventory_poll_status` distinguishes polled/unpolled. They are also in the job's
discovery result. Running software supplied manually is reported with source
`manual`, not `snmp`. When a successful poll returns a blank field and NetBox
already has a value, that value is kept with source `netbox-existing`: it is not
reported to Lifecycle as a new reading, and the field is listed in
`manual_fields`, so the job completes with warnings. A partial poll that seeds a
BIG-IP VE never replaces its license serial with the chassis serial.

For recurring vendor quirks, copy `discovery-overrides.example.yaml` beside the
executor configuration and set `NETOPS_DISCOVERY_OVERRIDES_FILE` to its path.
Mount it under `/config` for Docker, or deploy it under `/etc/netops-executor` for
systemd. Validate before rollout:

```sh
netops-executor check-discovery-overrides /etc/netops-executor/discovery-overrides.yaml
```

The file is reloaded for every job, so changing a rule requires no code release
or restart. Rules are evaluated in file order, then request `identity_rules`,
then `manual_fallback`. All match conditions in a rule must hold. Matches support
`sys_object_id_prefix` (OID arc boundaries), `manufacturer`, `platform`, `network`,
`sys_descr_regex`, and `hostname_regex`. A rule must have at least one condition.
`fields` accepts the same six identity fields. Each reader specifies exactly one
of `value` (manual provenance), `source` (`sysDescr`, `sysName`, `sysObjectID`), or
numeric `oid`. An OID uses GET by default; `walk: true` searches at most 256 rows.
An optional `regex` filters or extracts the value read:

- **Without a capture group it is a filter.** A value is kept whole only when the
  regex matches, so a walk takes the first matching row. For example, `^C9300`
  picks the Catalyst chassis model out of `entPhysicalModelName` and skips power
  supplies and modules. Anchor it, as in `^C9300-\d+[A-Z]*$`, when module names
  share the prefix. A GET whose value does not match leaves the field unset.
- **With a capture group it extracts** `group` (number or name, default 1).

Use `(?i)` for a case-insensitive match. Regex evaluation has a time limit and
input/output limits. `mode: fallback` fills blanks;
`mode: replace` explicitly replaces a reading. A missed regex or failed optional
read preserves the previous value and records a diagnostic. An invalid reloaded
file is reported as a warning; built-in discovery and manual fallback still run.
The job records applied rule IDs and the YAML SHA-256 for troubleshooting.

Your caller can send the same rule structure as `identity_rules` (up to 20 rules)
when it already knows an alternate OID and parser. A model OID with an optional
filter, in a discovery request:

```json
{
  "device_ip": "192.0.2.9",
  "site": "Sydney",
  "identity_rules": [
    {
      "id": "catalyst-9300-model",
      "match": {"sys_object_id_prefix": "1.3.6.1.4.1.9"},
      "mode": "replace",
      "fields": {
        "model": {"oid": "1.3.6.1.2.1.47.1.1.1.1.13", "walk": true, "regex": "^C9300-\\d+[A-Z]*$"}
      }
    }
  ]
}
```

Omit `regex` to take the first non-empty value as before. These are independent reads,
so an OID does not also need to be listed in `oids`. A subtree OID in `oids` alone
continues to be raw walk output and does not imply which identity field to fill.
The SRX5800 example illustrates the schema; use the OID and regex verified from
your device rather than assuming every SRX5800 exposes the same layout.

For Ansible, set `executor_discovery_overrides_src` to the controller's YAML path.
The playbook validates it with the installed CLI, copies it to
`/etc/netops-executor/discovery-overrides.yaml`, and writes the environment setting.

### Collection evidence, topology and upgrade readiness

Executor 0.26.0 sends safe collection observations to Lifecycle plugin 0.5.0 after
creating/updating a discovered device. Deploy the plugin first. The report tracks
per-component outcomes, actual poller and worker version, observed/manual/inferred
field provenance, readiness and neighbors. The plugin records changes between
observations; the resulting safe change list appears in `discovery.collection_report`
and the existing completion webhook. No license activation key enters observations,
metrics or the generic enrichment job summary.

Discovery requests now accept `collect_neighbors` (default true), `enrich_ssh`
(default true), and `backup_config` (default false), alongside normal queue and
schedule fields. LLDP uses the advertised local port ID rather than assuming its
port number equals ifIndex; Cisco CDP uses ifIndex mappings. Reported relationships
remain inventory evidence and do not create physical cables. Reciprocal matching
links are marked confirmed. An unsuccessful collection preserves prior relationships.

SSH enrichment uses the existing strict/pinned host keys, encrypted credentials,
eligibility and audit rules, and connects once: an unreachable host or a changed
host key fails every component with that one reason. Readiness `trust` passes only
for a key matched in known_hosts or an existing pin; a key pinned on first use
during the job is `unknown` until its fingerprint is verified. A configuration
snapshot containing a redacted stored credential is saved but not reported as a
restorable backup.

#### SSH credentials for discovered hosts

SNMP discovery reaches hosts that identified their own vendor, so a host that is
not in the inventory receives only:

- profiles whose `targets` name its IP, and
- unrestricted profiles (empty `targets`) opted in with `"discovery": true`.

Opt in a dedicated read-only profile rather than an administrator one:

```http
PUT /api/v1/credentials/discovery-ro
{"kind":"ssh","username":"netops-ro","password":"SECRET","discovery":true}
```

Such a host gets at most two authentication attempts per connection, below common
lockout thresholds (FortiGate's default is three). An inventory entry whose `host`
is the polled IP keeps its own `credential_profiles`, port and normal attempt
limit, whatever `device_type` SNMP reports. Hosts written as DNS names are not
matched. Profiles that are neither opted in nor scoped are skipped with a reason.
With `NETOPS_SSH_HOST_KEYS=pin`, a discovered host's key is trusted on first use;
pre-seed known_hosts where that is not acceptable. CLI command rejection or an unrecognized format
produces a component gap and never fabricates an entitlement or a healthy HA state.
Failed SNMP polls seeded with manual identity do not trigger SSH enrichment.

Device-observed license readers cover F5, Cisco Smart Licensing/classic IOS/NX-OS
usage, Arista license features, Junos license usage, PAN-OS subscriptions, FortiGate
service contract dates/VM status, ArubaOS controller summaries and NIOS license
types. Output varies by release, and only recognized formats are stored. Other
platforms explicitly report unsupported collection. Cisco license usage does not
prove a purchased contract; absence of a CLI expiration date stays unknown. Synthetic
`observed-device-…` references identify per-device product observations, not vendor
activation keys. F5 continues to store its full registration key as the entitlement
Reference. Existing license APIs and permissions are reused.

Read-only HA enrichment supports F5 device groups/failover/sync, Arista MLAG,
FortiGate FGCP peers and PAN-OS peers. Unsupported topology/precheck formats remain
unknown. Readiness checks record successful SSH credentials and host-key verification,
HA health when recognized, comparable free storage versus twice the preferred image
size, and optional private configuration backup. Backups are stored with mode 0600
under `NETOPS_BACKUP_ROOT/discovery/`, keyed by target and job; configurations are
not put in job results. F5 uses its existing recoverable backup workflow instead of
creating a new UCS during discovery. Unknown storage/backup/HA evidence does not
make a device ready.

Use Lifecycle's `/api/plugins/refresh/readiness/` endpoint or Upgrade Readiness menu
for the fleet report, preferred downloads, checks and reasons. A manually entered,
airgapped device can have a preferred version without a successful poll. The readiness
report stays unknown until fresh evidence is available. The platform upgrade workflow
still performs its own live validation before changes.

A complete SNMP failure also updates collection health for a unique existing
poller/address record. This path retains last-known inventory and relationships,
clears current readiness evidence, and never creates or retags a device. The job
still fails. An unknown or ambiguous target is explicitly skipped.
