"use strict";
// NetOps Executor console. Plain DOM, no build step; every request goes to the same API as scripts.
const $ = (id) => document.getElementById(id);

// ---------------------------------------------------------------- reference data
const PLATFORMS = {
  f5: "F5 BIG-IP",
  panos: "Palo Alto PAN-OS",
  eos: "Arista EOS",
  iosxe: "Cisco IOS XE",
  ios: "Cisco 2960-X",
  fortigate: "FortiGate",
  opengear: "Opengear",
  accounts: "Account passwords",
  tools: "Tools",
};
const SHORT = {
  f5: "F5",
  panos: "PAN-OS",
  eos: "EOS",
  iosxe: "IOS XE",
  ios: "2960-X",
  fortigate: "FortiGate",
  opengear: "Opengear",
  accounts: "Password",
  tools: "Tool",
};
const KINDS = {
  upgrade: ["f5", "F5 BIG-IP upgrade"],
  rollback: ["f5", "F5 BIG-IP rollback"],
  panos_upgrade: ["panos", "PAN-OS upgrade"],
  panos_tech_support: ["panos", "PAN-OS tech support file"],
  panos_aws_check: ["panos", "PAN-OS AWS drain check"],
  eos_upgrade: ["eos", "Arista EOS upgrade"],
  iosxe_upgrade: ["iosxe", "Cisco IOS XE upgrade"],
  ios_upgrade: ["ios", "Cisco 2960-X upgrade"],
  fortigate_upgrade: ["fortigate", "FortiGate upgrade"],
  opengear_upgrade: ["opengear", "Opengear upgrade"],
  password_rotation: ["accounts", "Password rotation"],
  panorama_password_rotation: ["accounts", "Panorama password rotation"],
  ssh: ["tools", "SSH commands"],
  http: ["tools", "HTTP requests"],
  snmp_walk: ["tools", "SNMP walk"],
  cipher_scan: ["tools", "Cipher scan"],
};
const UPGRADES = [
  "upgrade",
  "panos_upgrade",
  "eos_upgrade",
  "iosxe_upgrade",
  "ios_upgrade",
  "fortigate_upgrade",
  "opengear_upgrade",
];
const TOOL_KINDS = ["ssh", "http", "snmp_walk", "cipher_scan", "panos_aws_check"];
const STATUS = {
  queued: "Queued",
  running: "Running",
  needs_review: "Needs review",
  recovery_required: "Needs recovery",
  failed: "Failed",
  succeeded: "Succeeded",
  completed_with_warnings: "Completed with warnings",
  cancelled: "Cancelled",
  expired: "Expired",
  resolved: "Resolved",
  manually_completed: "Manually completed",
  in_progress: "In progress",
  needs_attention: "Needs attention",
  completed: "Completed",
  closing: "Closing",
};
const ACTIVE = ["queued", "running", "needs_review", "recovery_required"];
const SUCCEEDED = ["succeeded", "completed_with_warnings", "manually_completed"];
const HELD = ["needs_review", "recovery_required"];
const BATCH_OPEN = ["in_progress", "needs_attention", "closing"];
const ACTION_LABELS = { complete: "Manually complete", fail: "Manually fail", cancel: "Cancel" };
const WORDS = {
  ucs: "UCS",
  ha: "HA",
  waf: "WAF",
  asm: "ASM",
  ltm: "LTM",
  ssh: "SSH",
  http: "HTTP",
  snmp: "SNMP",
  api: "API",
  bgp: "BGP",
  ospf: "OSPF",
  mlag: "MLAG",
  cdp: "CDP",
  lldp: "LLDP",
  aws: "AWS",
  f5: "F5",
  id: "ID",
  ip: "IP",
};

// What can be submitted. `path` is the POST endpoint under /api/v1, `plan` its dry-run endpoint.
const REQUESTS = [
  { key: "f5-job", platform: "f5", title: "Upgrade, hotfix or backup", path: "jobs", plan: "plan" },
  { key: "f5-batch", platform: "f5", title: "Upgrade batch", path: "upgrade-batches", batch: true },
  { key: "panos-job", platform: "panos", title: "Upgrade", path: "panos/jobs", plan: "panos/plan" },
  {
    key: "panos-batch",
    platform: "panos",
    title: "Upgrade batch",
    path: "panos/upgrade-batches",
    batch: true,
  },
  { key: "panos-tsf", platform: "panos", title: "Tech support file", path: "panos/tech-support/jobs" },
  {
    key: "panos-aws",
    platform: "panos",
    title: "AWS drain check (read-only)",
    path: "panos/aws-drain/check",
    secret: true,
  },
  { key: "eos-job", platform: "eos", title: "Upgrade", path: "eos/jobs", plan: "eos/plan" },
  { key: "eos-batch", platform: "eos", title: "Upgrade batch", path: "eos/upgrade-batches", batch: true },
  { key: "iosxe-job", platform: "iosxe", title: "Upgrade", path: "iosxe/jobs", plan: "iosxe/plan" },
  {
    key: "iosxe-batch",
    platform: "iosxe",
    title: "Upgrade batch",
    path: "iosxe/upgrade-batches",
    batch: true,
  },
  {
    key: "iosxe-compare",
    platform: "iosxe",
    title: "Compare two configurations",
    path: "iosxe/config-compare",
    inline: true,
  },
  { key: "ios-job", platform: "ios", title: "Upgrade", path: "ios/jobs", plan: "ios/plan" },
  { key: "ios-batch", platform: "ios", title: "Upgrade batch", path: "ios/upgrade-batches", batch: true },
  {
    key: "fortigate-job",
    platform: "fortigate",
    title: "Upgrade",
    path: "fortigate/jobs",
    plan: "fortigate/plan",
  },
  {
    key: "fortigate-batch",
    platform: "fortigate",
    title: "Upgrade batch",
    path: "fortigate/upgrade-batches",
    batch: true,
  },
  {
    key: "opengear-job",
    platform: "opengear",
    title: "Upgrade",
    path: "opengear/jobs",
    plan: "opengear/plan",
  },
  {
    key: "opengear-batch",
    platform: "opengear",
    title: "Upgrade batch",
    path: "opengear/upgrade-batches",
    batch: true,
  },
  {
    key: "password",
    platform: "accounts",
    title: "Local account password",
    path: "password-rotation/jobs",
    plan: "password-rotation/plan",
    secret: true,
  },
  {
    key: "panorama-password",
    platform: "accounts",
    title: "Panorama-wide password",
    path: "password-rotation/panorama/jobs",
    plan: "password-rotation/panorama/plan",
    secret: true,
  },
  { key: "ssh", platform: "tools", title: "SSH commands", path: "ssh/jobs" },
  { key: "http", platform: "tools", title: "HTTP requests", path: "http/jobs" },
  { key: "snmp", platform: "tools", title: "SNMP walk", path: "snmp/walks" },
  { key: "cipher", platform: "tools", title: "TLS/SSH cipher scan", path: "cipher-scans" },
];
const EXAMPLES = {
  jobs: {
    queue: "upgrade",
    device: "192.0.2.10",
    install: true,
    reboot: true,
    drain: true,
    allowed_source_versions: ["16.1.5"],
    images: [
      {
        name: "BIGIP-17.1.2-0.0.5.iso",
        sha256: "REPLACE_WITH_SHA256",
        kind: "image",
        version: "17.1.2",
        build: "0.0.5",
      },
    ],
    validation_timeout: 600,
  },
  "upgrade-batches": {
    queue: "upgrade",
    name: "Change123",
    defaults: {
      install: true,
      reboot: true,
      allowed_source_versions: ["16.1.5"],
      images: [
        {
          name: "BIGIP-target.iso",
          sha256: "REPLACE_WITH_SHA256",
          kind: "image",
          version: "17.1.2",
          build: "0.0.5",
        },
      ],
      standalone_drain: {
        enabled: true,
        remaining_connections: 100,
        plateau_percent: 5,
        timeout_seconds: 600,
      },
      validation_policy: { noncritical_differences: "warn", on_timeout: "needs_review" },
    },
    waves: [
      { wave: 1, upgrade_at_a_time: 2, ips: ["192.0.2.10", "192.0.2.11"] },
      { wave: 2, upgrade_at_a_time: 1, ips: ["192.0.2.12"] },
    ],
  },
  "panos/upgrade-batches": {
    queue: "upgrade",
    name: "Change456",
    defaults: {
      panorama: "panorama",
      target_version: "11.1.6-h3",
      allowed_source_versions: ["10.2.9-h1", "10.2.10-h2"],
      validation_policy: { on_timeout: "needs_review" },
    },
    waves: [
      { wave: 1, upgrade_at_a_time: 2, serials: ["007951000123456", "007951000123457"] },
      { wave: 2, upgrade_at_a_time: 20, serials: ["007951000123458"] },
    ],
  },
  "panos/jobs": {
    queue: "upgrade",
    serial: "007951000123456",
    panorama: "panorama",
    target_version: "11.1.6-h3",
    allowed_source_versions: ["10.2.9-h1"],
  },
  "panos/aws-drain/check": {
    serial: "007951000123456",
    panorama: "panorama",
    aws_drain: { regions: ["us-east-1"], drain_seconds: 300 },
    aws_credentials: {
      access_key_id: "ASIAREPLACEWITHKEYID",
      secret_access_key: "REPLACE_WITH_SECRET_ACCESS_KEY",
      session_token: "REPLACE_WITH_SESSION_TOKEN",
    },
  },
  "panos/tech-support/jobs": {
    serial: "007951000123456",
    address: "192.0.2.60",
    backup_directory: "tac/case-0123",
  },
  "password-rotation/jobs": {
    queue: "priority",
    device: "192.0.2.72",
    device_type: "opengear",
    username: "automation",
    password: "REPLACE_WITH_DESIRED_PASSWORD",
    verification: "ssh_login",
  },
  "password-rotation/panorama/jobs": {
    queue: "priority",
    panorama: "panorama",
    username: "automation",
    password: "REPLACE_WITH_DESIRED_PASSWORD",
    templates: true,
    firewalls: true,
    allow_preview: true,
  },
  "opengear/jobs": {
    queue: "upgrade",
    device: "192.0.2.72",
    target_version: "5.3.3",
    allowed_source_versions: ["5.3.1"],
    image: { name: "im72xx-5.3.3.flash", sha256: "REPLACE_WITH_SHA256" },
    config_backup: true,
    stage_only: false,
  },
  "opengear/upgrade-batches": {
    queue: "upgrade",
    name: "console-servers",
    defaults: {
      target_version: "5.3.3",
      allowed_source_versions: ["5.3.1"],
      image: { name: "im72xx-5.3.3.flash", sha256: "REPLACE_WITH_SHA256" },
    },
    waves: [
      { wave: 1, upgrade_at_a_time: 1, devices: ["192.0.2.72"] },
      { wave: 2, upgrade_at_a_time: 2, devices: ["192.0.2.73", "192.0.2.74"] },
    ],
  },
  "eos/upgrade-batches": {
    queue: "upgrade",
    name: "Change789",
    defaults: {
      target_version: "4.32.2F",
      allowed_source_versions: ["4.30.5M", "4.31.3M"],
      image: { name: "EOS-4.32.2F.swi", sha256: "REPLACE_WITH_SHA256" },
    },
    overrides: { "192.0.2.31": { mlag_peer: "192.0.2.32" } },
    waves: [
      { wave: 1, upgrade_at_a_time: 1, devices: ["192.0.2.31"] },
      { wave: 2, upgrade_at_a_time: 10, devices: ["192.0.2.32", "192.0.2.33"] },
    ],
  },
  "eos/jobs": {
    queue: "upgrade",
    device: "192.0.2.31",
    target_version: "4.32.2F",
    allowed_source_versions: ["4.30.5M"],
    image: { name: "EOS-4.32.2F.swi", sha256: "REPLACE_WITH_SHA256" },
  },
  "iosxe/upgrade-batches": {
    queue: "upgrade",
    name: "Change790",
    defaults: {
      target_version: "17.12.6",
      allowed_source_versions: ["17.9.5", "17.12.4"],
      image: { name: "cat9k_iosxe.17.12.06.SPA.bin", sha256: "REPLACE_WITH_SHA256" },
      config_policy: {
        ignore: [{ name: "site-exec-banner", line: "^banner exec " }],
        removed: "warn",
      },
    },
    overrides: { "192.0.2.41": { peers: ["192.0.2.42"] } },
    waves: [
      { wave: 1, upgrade_at_a_time: 1, devices: ["192.0.2.41"] },
      { wave: 2, upgrade_at_a_time: 10, devices: ["192.0.2.42", "192.0.2.43"] },
    ],
  },
  "iosxe/jobs": {
    queue: "upgrade",
    device: "192.0.2.41",
    target_version: "17.12.6",
    allowed_source_versions: ["17.9.5"],
    image: { name: "cat9k_iosxe.17.12.06.SPA.bin", sha256: "REPLACE_WITH_SHA256" },
  },
  "iosxe/config-compare": {
    before: "PASTE show running-config FROM BEFORE THE UPGRADE",
    after: "PASTE show running-config FROM AFTER THE UPGRADE",
    config_policy: { ignore: [], rewrite: [] },
  },
  "ios/upgrade-batches": {
    queue: "upgrade",
    name: "Change791",
    defaults: {
      target_version: "15.2(7)E10",
      allowed_source_versions: ["15.2(7)E3", "15.2(7)E8"],
      image: {
        name: "c2960x-universalk9-tar.152-7.E10.tar",
        sha256: "REPLACE_WITH_SHA256",
        md5: "CISCO_PUBLISHED_MD5",
        device_url: "http://images.example.com/c2960x-universalk9-tar.152-7.E10.tar",
      },
    },
    waves: [
      { wave: 1, upgrade_at_a_time: 1, devices: ["192.0.2.51"] },
      { wave: 2, upgrade_at_a_time: 20, devices: ["192.0.2.52", "192.0.2.53"] },
    ],
  },
  "ios/jobs": {
    queue: "upgrade",
    device: "192.0.2.51",
    target_version: "15.2(7)E10",
    allowed_source_versions: ["15.2(7)E3"],
    image: { name: "c2960x-universalk9-tar.152-7.E10.tar", sha256: "REPLACE_WITH_SHA256" },
  },
  "fortigate/upgrade-batches": {
    queue: "upgrade",
    name: "Change792",
    defaults: {
      allowed_source_versions: ["7.4.4"],
      image: {
        name: "FGT_600E-v7.4.5.F-build2702-FORTINET.out",
        sha256: "REPLACE_WITH_SHA256",
        version: "7.4.5",
        build: 2702,
      },
      stage_only: true,
    },
    waves: [{ wave: 1, upgrade_at_a_time: 20, devices: ["192.0.2.61", "192.0.2.62"] }],
  },
  "fortigate/jobs": {
    queue: "upgrade",
    device: "192.0.2.61",
    software_source: "fortimanager",
    fortimanager: "fortimanager",
    allowed_source_versions: ["7.4.4"],
    image: {
      name: "FGT_600E-v7.4.5.F-build2702-FORTINET.out",
      sha256: "REPLACE_WITH_SHA256",
      version: "7.4.5",
      build: 2702,
    },
  },
  "ssh/jobs": {
    device: "192.0.2.10",
    device_type: "cisco_ios",
    commands: [{ command: "show version", timeout_seconds: 60 }],
    queue: "priority",
  },
  "http/jobs": {
    target: "panorama",
    queue: "priority",
    requests: [
      {
        method: "POST",
        path: "/api/",
        form: { type: "op", target: "FIREWALL_SERIAL", cmd: "<show><system><info/></system></show>" },
      },
    ],
  },
  "snmp/walks": { device_ip: "192.0.2.10", oids: ["1.3.6.1.2.1.1"], queue: "priority" },
  "cipher-scans": { device_ip: "192.0.2.10", port: 443, protocol: "https", queue: "priority" },
};

// ---------------------------------------------------------------- state
const state = {
  token: "",
  devices: [],
  view: "overview",
  jobId: null,
  batchId: null,
  requestKey: "f5-job",
  jobFilter: { search: "", kind: "", status: "", batch: null },
  batchFilter: { kind: "", state: "open" },
  activity: null,
  batches: [],
  openapi: null,
  drafts: new Map(),
  submission: { signature: "", key: "" },
  open: new Set(),
  busy: false,
  again: false,
};

// ---------------------------------------------------------------- helpers
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  if (typeof props === "string") node.className = props;
  else if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key === "value") node.value = value;
      else if (key.startsWith("on")) node[key] = value;
      else node.setAttribute(key, value === true ? "" : value);
    }
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
}
let messageTimer = null;
function message(text, error = false) {
  clearTimeout(messageTimer);
  $("message").textContent = text;
  $("message").className = error ? "error" : "";
  messageTimer = setTimeout(() => ($("message").textContent = ""), error ? 12000 : 5000);
}
function describeError(status, detail) {
  if (Array.isArray(detail)) {
    return detail
      .map((d) => {
        const where = (d.loc || []).filter((part) => part !== "body").join(".");
        return (where ? where + ": " : "") + d.msg;
      })
      .join("; ");
  }
  if (typeof detail === "string") return detail;
  return `HTTP ${status}` + (detail ? ": " + JSON.stringify(detail) : "");
}
async function api(path, method = "GET", body, key) {
  const headers = { Authorization: `Bearer ${state.token}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (key) headers["Idempotency-Key"] = key;
  const response = await fetch("api/v1/" + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401) {
    disconnect("The API token was refused. Connect again.");
    throw new Error("The API token was refused.");
  }
  if (!response.ok) {
    let detail = null;
    try {
      detail = (await response.json()).detail;
    } catch {
      detail = response.statusText;
    }
    const error = new Error(describeError(response.status, detail));
    error.status = response.status;
    throw error;
  }
  return response.json();
}
function humanize(text) {
  const words = String(text || "")
    .replaceAll(":", ": ")
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((word) => WORDS[word.toLowerCase()] || word);
  if (!words.length) return "";
  words[0] = words[0][0].toUpperCase() + words[0].slice(1);
  return words.join(" ");
}
const kindLabel = (kind) => KINDS[kind]?.[1] || humanize(kind);
const platformOf = (kind) => KINDS[kind]?.[0] || "tools";
const statusLabel = (status) => STATUS[status] || humanize(status);
function deviceName(device) {
  const known = state.devices.find((d) => d.id === device || d.host === device);
  return known && known.id !== known.host ? `${known.id} · ${known.host}` : device || "(no device)";
}
function absolute(ts) {
  return ts ? new Date(ts * 1000).toLocaleString() : "";
}
function ago(ts) {
  if (!ts) return "";
  const seconds = Math.max(0, Date.now() / 1000 - ts);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m ago`;
  return new Date(ts * 1000).toLocaleDateString();
}
const when = (ts) => (ts ? el("time", { title: absolute(ts), text: ago(ts) }) : null);
function clock(ts) {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function badge(status, big = false) {
  return el("span", { class: `badge ${status}${big ? " big" : ""}`, text: statusLabel(status) });
}
const tag = (kind) => el("span", { class: "tag", text: SHORT[platformOf(kind)], title: kindLabel(kind) });
function bar(percent, done = false) {
  const fill = el("span");
  fill.style.width = Math.max(0, Math.min(100, percent || 0)) + "%";
  return el("div", { class: "bar" + (done ? " done" : ""), role: "presentation" }, fill);
}
function describe(item) {
  if (item === null || item === undefined) return "";
  if (typeof item !== "object") return String(item);
  if (Array.isArray(item)) return item.map(describe).join(", ");
  const parts = [];
  const name = item.object || item.name || item.interface || item.neighbor || item.peer;
  if (item.category) parts.push(humanize(item.category) + ":");
  if (name) parts.push(String(name));
  if (item.objects) parts.push(item.objects.slice(0, 20).join(", "));
  if (item.change) parts.push(item.change);
  for (const [key, value] of Object.entries(item)) {
    if (["category", "object", "name", "interface", "neighbor", "peer", "objects", "change"].includes(key))
      continue;
    if (value === null || typeof value === "object") continue;
    parts.push(`${key.replaceAll("_", " ")} ${value}`);
  }
  return parts.join(" ") || JSON.stringify(item);
}
function remembered() {
  try {
    return localStorage.getItem("netops.operator") || "";
  } catch {
    return "";
  }
}
function remember(name) {
  try {
    localStorage.setItem("netops.operator", name);
  } catch {
    /* private window: nothing to remember */
  }
}
function batchChip(batch) {
  if (!batch) return null;
  const label = `${batch.name || "batch"} · W${batch.wave}`;
  return el("button", {
    type: "button",
    class: "batch-chip",
    title: `Batch ${batch.name || batch.id}, wave ${batch.wave}: show only this batch's jobs`,
    text: label,
    onclick: (event) => {
      event.stopPropagation();
      showBatchJobs(batch);
    },
  });
}
function counts(jobs) {
  const c = { total: jobs.length, done: 0, running: 0, review: 0, bad: 0, queued: 0, other: 0 };
  for (const j of jobs) {
    if (SUCCEEDED.includes(j.status)) c.done++;
    else if (j.status === "running") c.running++;
    else if (HELD.includes(j.status)) c.review++;
    else if (j.status === "failed") c.bad++;
    else if (j.status === "queued") c.queued++;
    else c.other++;
  }
  return c;
}
function segmented(c) {
  const node = el("div", { class: "bar segmented", role: "presentation" });
  for (const [n, cls] of [
    [c.done, "seg-done"],
    [c.running, "seg-run"],
    [c.review, "seg-review"],
    [c.bad, "seg-bad"],
    [c.other, "seg-idle"],
  ]) {
    if (!n) continue;
    const part = el("span", cls);
    part.style.width = (100 * n) / Math.max(1, c.total) + "%";
    node.append(part);
  }
  return node;
}
function countText(c) {
  const parts = [`${c.done} of ${c.total} done`];
  if (c.running) parts.push(`${c.running} running`);
  if (c.review) parts.push(`${c.review} need${c.review === 1 ? "s" : ""} you`);
  if (c.bad) parts.push(`${c.bad} failed`);
  if (c.other) parts.push(`${c.other} cancelled or expired`);
  if (c.queued) parts.push(`${c.queued} waiting`);
  return parts.join(" · ");
}
function openGate(job) {
  return (job.validation_gates || []).findLast((g) => g.state === "open");
}
function jobNote(job, waiting) {
  if (waiting) return [waiting.detail, waiting.reason === "blocked"];
  const progress = job.result?.progress || {};
  if (job.status === "running") {
    const step = progress.step ? humanize(progress.step) : "Starting";
    return [step + (progress.percent != null ? ` · ${progress.percent}%` : ""), false];
  }
  if (job.status === "needs_review") {
    const gate = openGate(job);
    return ["Held at " + (gate ? humanize(gate.phase) : "a validation gate"), true];
  }
  if (job.status === "recovery_required") return ["Needs recovery: " + (job.result?.error || "check the device"), true];
  if (job.status === "failed" && job.result?.error) return [job.result.error, true];
  const action = job.result?.operator_action;
  if (action) {
    const verb = { complete: "Manually completed", fail: "Manually failed", cancel: "Cancelled" }[action.action];
    return [`${verb} by ${action.operator || "an operator"}${action.reason ? ": " + action.reason : ""}`, false];
  }
  return [null, false];
}
// Replace only the sections whose content changed, so a form being filled in survives polling.
function patch(container, sections) {
  const wanted = sections.filter(Boolean);
  const existing = new Map([...container.children].map((child) => [child.dataset.key, child]));
  const nodes = wanted.map((section) => {
    const old = existing.get(section.key);
    if (old && old.dataset.sig === section.sig) return old;
    const node = section.build();
    node.dataset.key = section.key;
    node.dataset.sig = section.sig;
    return node;
  });
  for (const child of [...container.children]) if (!nodes.includes(child)) child.remove();
  nodes.forEach((node, index) => {
    if (container.children[index] !== node) container.insertBefore(node, container.children[index] || null);
  });
}
const section = (key, data, build) => ({ key, sig: JSON.stringify(data), build });
function rememberedDetails(key, summaryText, build, onOpen) {
  const details = el("details", { open: state.open.has(key) }, el("summary", null, summaryText));
  let filled = false;
  const fill = () => {
    if (filled) return;
    filled = true;
    const content = build();
    if (content instanceof Promise) content.then((node) => details.append(node));
    else details.append(content);
    if (onOpen) onOpen();
  };
  details.ontoggle = () => {
    if (details.open) {
      state.open.add(key);
      fill();
    } else state.open.delete(key);
  };
  if (details.open) fill();
  return details;
}
async function download(path, fallback) {
  try {
    const response = await fetch("api/v1/" + path, { headers: { Authorization: "Bearer " + state.token } });
    if (!response.ok) throw new Error("Download failed (HTTP " + response.status + ")");
    const url = URL.createObjectURL(await response.blob());
    const link = el("a", {
      href: url,
      download:
        (response.headers.get("content-disposition") || "").match(/filename="?([^";]+)/)?.[1] || fallback,
    });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    message(error.message, true);
  }
}

// ---------------------------------------------------------------- operator actions
function actionForm(path, labelSuffix, enabled, what) {
  const operator = el("input", { autocomplete: "name", placeholder: "Your name", value: remembered() });
  const reason = el("input", { placeholder: "Why (5 characters or more)", maxlength: "1000" });
  const buttons = ["complete", "fail", "cancel"].map((action) =>
    el("button", {
      type: "button",
      class: action === "complete" ? "primary" : action === "fail" ? "danger" : "",
      disabled: !enabled[action],
      text: ACTION_LABELS[action] + labelSuffix,
      onclick: () => act(path, action, operator, reason, what),
    }),
  );
  return el(
    "form",
    { class: "action-form", onsubmit: (event) => event.preventDefault() },
    el(
      "div",
      "pair",
      el("label", null, "Operator", operator),
      el("label", null, "Reason (optional for cancel)", reason),
    ),
    el("div", "buttons", ...buttons),
  );
}
async function act(path, action, operator, reason, what) {
  const body = {};
  if (operator.value.trim()) body.operator = operator.value.trim();
  if (reason.value.trim()) body.reason = reason.value.trim();
  if (action !== "cancel" && (!body.operator || (body.reason || "").length < 5)) {
    message(ACTION_LABELS[action] + " needs your name and a reason of 5 characters or more.", true);
    (body.operator ? reason : operator).focus();
    return;
  }
  if (!confirm(`${ACTION_LABELS[action]} ${what}?`)) return;
  try {
    await api(path + "/" + action, "POST", body);
    if (body.operator) remember(body.operator);
    message(ACTION_LABELS[action] + " recorded.");
    await refresh();
  } catch (error) {
    message(error.message, true);
  }
}

// ---------------------------------------------------------------- routing and polling
const VIEWS = ["overview", "jobs", "batches", "new", "system"];
function go(view, id) {
  const hash = "#" + view + (id ? "/" + id : "");
  if (location.hash === hash) route();
  else location.hash = hash;
}
function route() {
  const [view, ...rest] = decodeURIComponent(location.hash.slice(1)).split("/");
  const id = rest.join("/") || null;
  state.view = VIEWS.includes(view) ? view : "overview";
  for (const name of VIEWS) $("view-" + name).hidden = name !== state.view;
  document.querySelectorAll("#nav a").forEach((link) => {
    if (link.dataset.view === state.view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  if (state.view === "jobs") state.jobId = id;
  if (state.view === "batches") state.batchId = id;
  if (state.view === "new") {
    if (REQUESTS.some((r) => r.key === id)) state.requestKey = id;
    renderCatalog();
    renderComposer();
  }
  $("view-jobs").classList.toggle("has-detail", Boolean(state.jobId));
  $("view-batches").classList.toggle("has-detail", Boolean(state.batchId));
  $("view-new").classList.toggle("has-detail", state.view === "new" && Boolean(id));
  if (state.view === "jobs" && !state.jobId) emptyDetail($("job-detail"), "Select a job to see its details.");
  if (state.view === "batches" && !state.batchId)
    emptyDetail($("batch-detail"), "Select a batch to see its waves and jobs.");
  window.scrollTo(0, 0);
  refresh();
}
function emptyDetail(container, text) {
  container.replaceChildren(el("div", "empty-detail", el("p", null, text)));
}
async function refresh() {
  if (!state.token) return;
  if (state.busy) {
    state.again = true;
    return;
  }
  state.busy = true;
  try {
    state.activity = await api("activity");
    renderPulse();
    if (state.view === "overview") {
      state.batches = await api("upgrade-batches?limit=100");
      renderOverview();
    } else if (state.view === "jobs") await refreshJobs();
    else if (state.view === "batches") await refreshBatches();
    else if (state.view === "system") await refreshSystem();
  } catch (error) {
    if (state.token) message(error.message, true);
  } finally {
    state.busy = false;
    if (state.again) {
      state.again = false;
      refresh();
    }
  }
}

// ---------------------------------------------------------------- pulse (top bar)
function renderPulse() {
  const s = state.activity.summary;
  const chips = [
    [s.needs_review, `${s.needs_review} need${s.needs_review === 1 ? "s" : ""} review`, "needs_review"],
    [s.recovery_required, `${s.recovery_required} need${s.recovery_required === 1 ? "s" : ""} recovery`, "recovery_required"],
    [s.running, `${s.running} running`, "running"],
    [s.queued, `${s.queued} queued` + (s.blocked ? ` (${s.blocked} blocked)` : ""), "queued"],
  ]
    .filter(([n]) => n)
    .map(([, text, status]) =>
      el("button", {
        type: "button",
        class: "badge " + status,
        text,
        title: "Show these jobs",
        onclick: () => showJobs({ status }),
      }),
    );
  $("pulse").replaceChildren(...(chips.length ? chips : [el("span", { class: "muted", text: "Idle" })]));
}
function showJobs(filter) {
  state.jobFilter = { search: "", kind: "", status: "", batch: null, ...filter };
  syncJobFilters();
  go("jobs");
}
function showBatchJobs(batch) {
  state.jobFilter = { ...state.jobFilter, batch: { id: batch.id, name: batch.name }, status: "" };
  syncJobFilters();
  if (state.view === "jobs") refresh();
  else go("jobs");
}

// ---------------------------------------------------------------- overview
function card(status, onclick, ...children) {
  return el("div", { class: `card s-${status}`, onclick }, ...children);
}
function renderOverview() {
  const { held, queued } = state.activity;
  const needs = held.filter((h) => h.state !== "running");
  const running = held.filter((h) => h.state === "running");
  $("needs-count").textContent = needs.length || "";
  $("running-count").textContent = running.length || "";
  $("queued-count").textContent = queued.length || "";
  $("needs").replaceChildren(
    ...(needs.length
      ? needs.map((h) =>
          card(
            h.state,
            () => go("jobs", h.job.id),
            el(
              "div",
              "head",
              badge(h.state),
              el("strong", null, deviceName(h.device)),
              tag(h.job.kind),
              el("span", "muted", kindLabel(h.job.kind)),
              batchChip(h.job.batch),
            ),
            el("p", null, h.detail),
            h.blocking.length
              ? el("span", "muted", `Blocking ${h.blocking.length} queued job${h.blocking.length > 1 ? "s" : ""}`)
              : null,
          ),
        )
      : [el("p", "empty", "Nothing needs you right now.")]),
  );
  $("running").replaceChildren(
    ...(running.length
      ? running.map((h) =>
          card(
            "running",
            () => go("jobs", h.job.id),
            el(
              "div",
              "head",
              el("strong", null, deviceName(h.device)),
              tag(h.job.kind),
              el("span", "muted", kindLabel(h.job.kind)),
              batchChip(h.job.batch),
            ),
            el(
              "div",
              "progress-line",
              el("span", null, h.job.step ? humanize(h.job.step) : "Starting"),
              h.job.percent != null ? el("span", null, h.job.percent + "%") : null,
              el("span", null, "started ", when(h.job.started_at || h.job.created)),
            ),
            h.job.percent != null ? bar(h.job.percent) : null,
          ),
        )
      : [el("p", "empty", "Nothing is running.")]),
  );
  const live = state.batches.filter((b) => BATCH_OPEN.includes(b.status));
  $("live-batches").replaceChildren(
    ...(live.length
      ? live.map((b) => {
          const c = counts(b.jobs);
          return card(
            b.status,
            () => go("batches", b.id),
            el(
              "div",
              "head",
              badge(b.status),
              el("strong", null, b.name),
              tag(b.kind),
              el("span", "muted", `${b.device_count} devices`),
            ),
            segmented(c),
            el("span", "muted", countText(c)),
          );
        })
      : [el("p", "empty", "No open batches.")]),
  );
  $("queued").replaceChildren(
    ...(queued.length
      ? queued.map((q) =>
          el(
            "div",
            { class: "row s-queued", onclick: () => go("jobs", q.id) },
            el("a", { class: "title", href: "#jobs/" + q.id, text: deviceName(q.device) }),
            el("span", "side", tag(q.kind)),
            el("span", "sub", kindLabel(q.kind), batchChip(q.batch), el("span", null, "·"), when(q.created)),
            el("span", { class: "note" + (q.waiting.reason === "blocked" ? " warn" : ""), text: q.waiting.detail }),
          ),
        )
      : [el("p", "empty", "Nothing is queued.")]),
  );
}

// ---------------------------------------------------------------- jobs
function fillKindSelect(select) {
  select.append(
    el("option", { value: "", text: "All job types" }),
    el("option", { value: UPGRADES.join(","), text: "All upgrades" }),
  );
  for (const [platform, name] of Object.entries(PLATFORMS)) {
    const kinds = Object.keys(KINDS).filter((k) => KINDS[k][0] === platform);
    const group = el("optgroup", { label: name });
    if (kinds.length > 1) group.append(el("option", { value: kinds.join(","), text: "All " + name }));
    for (const k of kinds) group.append(el("option", { value: k, text: KINDS[k][1] }));
    select.append(group);
  }
}
function syncJobFilters() {
  const f = state.jobFilter;
  $("job-search").value = f.search;
  $("job-kind").value = f.kind;
  $("job-status").value = f.status;
  $("job-batch-filter").hidden = !f.batch;
  if (f.batch) {
    $("job-batch-filter").replaceChildren(
      el("span", null, "Batch ", el("strong", null, f.batch.name || f.batch.id.slice(0, 8))),
      el(
        "span",
        "buttons",
        el("button", { type: "button", text: "Open batch", onclick: () => go("batches", f.batch.id) }),
        el("button", {
          type: "button",
          text: "Clear",
          "aria-label": "Clear the batch filter",
          onclick: () => {
            state.jobFilter.batch = null;
            syncJobFilters();
            refresh();
          },
        }),
      ),
    );
  }
}
async function refreshJobs() {
  const f = state.jobFilter;
  const params = new URLSearchParams({ limit: "200" });
  if (f.search) params.set("search", f.search);
  if (f.kind) params.set("kind", f.kind);
  if (f.status) params.set("status", f.status);
  if (f.batch) params.set("batch", f.batch.id);
  const id = state.jobId;
  const [jobs, detail] = await Promise.all([
    api("jobs?" + params),
    id
      ? Promise.all([api("jobs/" + id), api("jobs/" + id + "/summary")]).catch((error) => error)
      : null,
  ]);
  renderJobList(jobs);
  if (id !== state.jobId) return;
  if (detail instanceof Error) {
    if (detail.status === 404) emptyDetail($("job-detail"), "That job does not exist.");
    else throw detail;
  } else if (detail) renderJob(...detail);
}
function jobRow(job, waiting) {
  const [note, warn] = jobNote(job, waiting);
  const progress = job.result?.progress;
  return el(
    "div",
    {
      class: `row s-${job.status}`,
      "aria-current": job.id === state.jobId ? "true" : null,
      onclick: () => go("jobs", job.id),
    },
    el("a", { class: "title", href: "#jobs/" + job.id, text: deviceName(job.device) }),
    el("span", "side", badge(job.status)),
    el("span", "sub", tag(job.kind), kindLabel(job.kind), batchChip(job.batch), el("span", null, "·"), when(job.created)),
    note ? el("span", { class: "note" + (warn ? " warn" : ""), text: note }) : null,
    job.status === "running" && progress?.percent != null ? bar(progress.percent) : null,
  );
}
function renderJobList(jobs) {
  const waiting = new Map((state.activity?.queued || []).map((q) => [q.id, q.waiting]));
  const f = state.jobFilter;
  const filtered = f.search || f.kind || f.status || f.batch;
  $("job-count").textContent =
    jobs.length >= 200 ? "Newest 200 matching jobs" : `${jobs.length} job${jobs.length === 1 ? "" : "s"}`;
  $("job-list").replaceChildren(
    ...(jobs.length
      ? jobs.map((job) => jobRow(job, waiting.get(job.id)))
      : [el("p", "empty", filtered ? "No jobs match these filters." : "No jobs yet. Start one from New request.")]),
  );
}
function renderJob(job, summary) {
  const gate = openGate(job);
  const held = HELD.includes(job.status);
  const enabled = {
    complete: !SUCCEEDED.includes(job.status),
    fail: !SUCCEEDED.includes(job.status) && !(job.status === "failed" && !job.lock_held),
    cancel: ACTIVE.includes(job.status),
  };
  const actionable = enabled.complete || enabled.fail || enabled.cancel;
  const result = job.result || {};
  const notes = summary.attention.filter((item) => !item.includes("/complete, /fail or /cancel"));
  const actions = section("actions", [job.id, job.status, gate?.id, job.lock_held], () =>
    jobActions(job, gate, enabled),
  );
  patch($("job-detail"), [
    section("head", [job.id, job.status, job.lock_held, job.batch, job.parent, job.queue, job.started_at, summary.kind_label], () =>
      jobHead(job, summary),
    ),
    result.progress && ACTIVE.includes(job.status)
      ? section("progress", [job.id, result.progress], () => jobProgress(result.progress))
      : null,
    held && actionable ? actions : null,
    notes.length
      ? section("notes", [job.id, notes, job.status], () =>
          el(
            "div",
            { class: "box" + (SUCCEEDED.includes(job.status) ? "" : " attention") },
            el("h2", null, SUCCEEDED.includes(job.status) ? "Notes" : "Attention"),
            el("ul", null, ...notes.map((item) => el("li", null, item))),
          ),
        )
      : null,
    section("facts", [job.id, summary.facts], () => jobFacts(summary.facts)),
    !held && actionable ? actions : null,
    ltmRows(job) ? section("ltm", [job.id, result.pre_validation, result.post_validation], () => ltmTable(job)) : null,
    result.validation_report
      ? section("report", [job.id, result.validation_report], () => validationReport(result.validation_report))
      : null,
    summary.reviews.length
      ? section("reviews", [job.id, summary.reviews], () => reviewTable(summary.reviews))
      : null,
    TOOL_KINDS.includes(job.kind) && Object.keys(result).length
      ? section("result", [job.id, job.updated], () => toolResult(job))
      : null,
    section("files", [job.id, job.status, result.backup, result.artifacts, result.rollback], () => jobFiles(job)),
    section("timeline", [job.id, summary.timeline], () => timeline(summary.timeline)),
    section("raw", [job.id, job.updated], () => rawJob(job)),
  ]);
}
function jobHead(job, summary) {
  return el(
    "div",
    "detail-head",
    el("a", { class: "back link", href: "#jobs", text: "← All jobs" }),
    el(
      "div",
      "title-line",
      el("h1", null, deviceName(job.device)),
      badge(job.status, true),
      job.lock_held ? el("span", { class: "lock", text: "Device locked" }) : null,
    ),
    el(
      "div",
      "meta",
      el("span", null, tag(job.kind), " ", summary.kind_label),
      el("span", null, "Queue ", job.queue),
      el("span", null, "Created ", when(job.created)),
      job.started_at ? el("span", null, "Started ", when(job.started_at)) : null,
      el("span", null, "Job ", el("span", { class: "mono", text: job.id })),
    ),
    job.batch || job.parent
      ? el(
          "div",
          "relations",
          job.batch
            ? el(
                "a",
                { class: "batch-chip", href: "#batches/" + job.batch.id },
                `Batch ${job.batch.name || job.batch.id.slice(0, 8)} · wave ${job.batch.wave} →`,
              )
            : null,
          job.batch
            ? el("button", {
                type: "button",
                class: "link",
                text: "List this batch's jobs",
                onclick: () => showBatchJobs(job.batch),
              })
            : null,
          job.parent
            ? el("a", { class: "batch-chip", href: "#jobs/" + job.parent }, `Rolls back job ${job.parent.slice(0, 8)} →`)
            : null,
        )
      : null,
  );
}
function jobProgress(progress) {
  const op = progress.operation || {};
  const detail = [];
  if (op.kind) detail.push(humanize(op.kind) + (op.serial ? ` (${op.serial})` : ""));
  if (op.percent != null) detail.push(op.percent + "%");
  if (op.remaining_seconds != null) detail.push(`${op.remaining_seconds}s left`);
  return el(
    "div",
    "box",
    el(
      "div",
      "progress-line",
      el("strong", null, progress.step ? humanize(progress.step) : "Starting"),
      progress.steps_total ? el("span", null, `Step ${progress.steps_completed || 0} of ${progress.steps_total}`) : null,
      progress.percent != null ? el("span", null, progress.percent + "%") : null,
      detail.length ? el("span", null, detail.join(" · ")) : null,
    ),
    bar(progress.percent ?? op.percent ?? 0),
  );
}
function jobActions(job, gate, enabled) {
  const held = HELD.includes(job.status);
  const findings = gate?.findings || {};
  const critical = findings.critical || [];
  const differences = findings.differences || [];
  let intro;
  if (job.status === "needs_review")
    intro = `Held at ${gate ? humanize(gate.phase) : "a validation gate"}. Manually complete accepts these findings and lets the job finish its remaining steps (restore traffic, save the configuration). Manually fail or cancel ends it now and leaves the device as it is.`;
  else if (job.status === "recovery_required")
    intro = "The device may be part-way through a change. Check it first: manually complete if it is fine, otherwise manually fail. Any of the three releases the device.";
  else if (job.status === "running")
    intro = "The job stops at its next safe point and ends with your outcome. A cancel that leaves the device part-way through a change keeps it held in recovery.";
  else if (job.status === "queued") intro = "The job has not started; any action ends it before it touches the device.";
  else intro = "Manually complete closes this job out as done, so a batch wave can move on.";
  return el(
    "div",
    { class: "box" + (held ? " attention" + (job.status === "recovery_required" ? " bad" : "") : "") },
    el("h2", null, held ? "Needs you" : "Operator actions"),
    el("p", "hint", intro),
    critical.length || differences.length
      ? el(
          "div",
          "findings",
          critical.length
            ? el("div", null, el("h3", null, "Critical"), el("ul", null, ...critical.map((c) => el("li", { class: "critical", text: describe(c) }))))
            : null,
          differences.length
            ? el(
                "div",
                null,
                el("h3", null, `Differences (${differences.length})`),
                el("ul", null, ...differences.slice(0, 50).map((d) => el("li", { text: describe(d) }))),
                differences.length > 50 ? el("p", "muted", `${differences.length - 50} more in the full record.`) : null,
              )
            : null,
        )
      : null,
    actionForm("jobs/" + job.id, "", enabled, `this ${kindLabel(job.kind)} job on ${deviceName(job.device)}`),
  );
}
function jobFacts(facts) {
  const rows = facts.filter((f) => !["Device", "Job"].includes(f.label));
  if (!rows.length) return el("div");
  return el(
    "div",
    "box",
    el("h2", null, "Summary"),
    el("dl", "facts", ...rows.flatMap((f) => [el("dt", null, f.label), el("dd", null, f.value)])),
  );
}
const LTM = [
  ["virtual_servers", "Virtual servers"],
  ["pools", "Pools"],
  ["nodes", "Nodes"],
  ["virtual_ips", "Virtual addresses"],
];
function ltmRows(job) {
  const before = job.result?.pre_validation;
  return ["upgrade", "rollback"].includes(job.kind) && before && LTM.some(([key]) => before[key]);
}
function ltmTable(job) {
  const { pre_validation: before = {}, post_validation: after = {} } = job.result;
  const cell = (s, key) => (s?.[key] ? `${s[key].up} / ${s[key].total}` : "—");
  return el(
    "div",
    "box",
    el("h2", null, "Traffic objects (up / total)"),
    el(
      "div",
      "table-wrap",
      el(
        "table",
        null,
        el("tr", null, el("th", null, ""), el("th", null, "Before"), el("th", null, "After")),
        ...LTM.map(([key, label]) => el("tr", null, el("td", null, label), el("td", null, cell(before, key)), el("td", null, cell(after, key)))),
        el(
          "tr",
          null,
          el("td", null, "WAF policies"),
          el("td", null, String(before?.waf_policies ?? "—")),
          el("td", null, String(after?.waf_policies ?? "—")),
        ),
      ),
    ),
  );
}
function validationReport(report) {
  const lists = [
    ["not_restored", "Not restored"],
    ["changed", "Changed"],
    ["counts", "Counts"],
    ["not_compared", "Not compared"],
  ].filter(([key]) => report[key]?.length);
  const config = report.config;
  return el(
    "div",
    "box",
    el("h2", null, "Validation report"),
    !lists.length && !config ? el("p", "hint", "Everything compared matched.") : null,
    ...lists.map(([key, label]) =>
      el("div", "findings", el("h3", null, `${label} (${report[key].length})`), el("ul", null, ...report[key].slice(0, 50).map((item) => el("li", { text: describe(item) })))),
    ),
    config
      ? el(
          "p",
          "hint",
          config.equivalent
            ? "Configuration: equivalent before and after."
            : `Configuration: ${config.removed_count} line${config.removed_count === 1 ? "" : "s"} removed, ${config.added_count} added (full differences in the artifacts).`,
        )
      : null,
  );
}
function reviewTable(reviews) {
  return el(
    "div",
    "box",
    el("h2", null, "Validation gates"),
    el(
      "div",
      "table-wrap",
      el(
        "table",
        null,
        el("tr", null, ...["Gate", "Decision", "Operator", "Reason"].map((h) => el("th", null, h))),
        ...reviews.map((r) => el("tr", null, el("td", null, r.phase), el("td", null, r.decision), el("td", null, r.operator), el("td", null, r.reason))),
      ),
    ),
  );
}
function toolResult(job) {
  const { progress, completed_steps, ...rest } = job.result;
  return el("div", "box", el("h2", null, "Result"), el("pre", null, JSON.stringify(rest, null, 2)));
}
function jobFiles(job) {
  const result = job.result || {};
  const files = [];
  if (result.artifacts?.length) {
    for (const item of result.artifacts) {
      files.push(
        el("button", {
          type: "button",
          text: `${humanize(item.kind)}: ${item.name}`,
          title: `${item.bytes} bytes · sha256 ${item.sha256}`,
          onclick: () => download(`jobs/${job.id}/artifacts/${encodeURIComponent(item.name)}`, item.name),
        }),
      );
    }
  } else if (result.backup) {
    files.push(
      el("button", { type: "button", text: "Download backup", onclick: () => download(`jobs/${job.id}/backup`, job.id + ".ucs") }),
    );
  }
  const canRollback =
    job.kind === "upgrade" &&
    result.rollback &&
    ["succeeded", "completed_with_warnings", "failed", "resolved", "recovery_required", "manually_completed"].includes(job.status);
  if (!files.length && !canRollback) return el("div");
  const stopped = el("input", { type: "checkbox" });
  return el(
    "div",
    "box",
    el("h2", null, canRollback ? "Files and rollback" : "Files"),
    files.length ? el("div", "buttons", ...files) : null,
    canRollback
      ? el(
          "div",
          "action-form",
          el("p", "hint", `Roll back reboots the device into its original volume (${result.rollback.volume}, ${result.rollback.version} build ${result.rollback.build}) as a new linked job.`),
          job.status === "recovery_required" ? el("label", "check", stopped, "I have stopped this job's worker") : null,
          el(
            "div",
            "buttons",
            el("button", {
              type: "button",
              class: "danger",
              text: "Roll back to the original volume",
              onclick: () => rollback(job, stopped.checked),
            }),
          ),
        )
      : null,
  );
}
async function rollback(job, stopped) {
  if (!confirm(`Reboot ${deviceName(job.device)} into the original volume recorded by this job?`)) return;
  try {
    const created = await api(`jobs/${job.id}/rollback`, "POST", { worker_stopped: stopped }, "rollback-" + job.id);
    message("Rollback queued.");
    go("jobs", created.id);
  } catch (error) {
    message(error.message, true);
  }
}
function timeline(entries) {
  return el(
    "div",
    "box",
    el("h2", null, "Timeline"),
    entries.length
      ? el(
          "div",
          "timeline",
          ...entries.map((t) =>
            el("div", null, el("span", { class: "mono", text: clock(t.time) }), el("span", { class: "mono elapsed", text: t.elapsed }), el("span", null, t.text)),
          ),
        )
      : el("p", "hint", "No milestones yet."),
  );
}
function rawJob(job) {
  return el(
    "div",
    "box",
    rememberedDetails("events", "Every event", async () => {
      try {
        const events = await api(`jobs/${job.id}/events?limit=1000`);
        return el(
          "pre",
          null,
          events.map((e) => `${clock(e.time)}  ${e.step}  ${JSON.stringify(e.data)}`).join("\n") || "No events.",
        );
      } catch (error) {
        return el("p", "error", error.message);
      }
    }),
    rememberedDetails("record", "Full job record (JSON)", () => el("pre", null, JSON.stringify(job, null, 2))),
  );
}

// ---------------------------------------------------------------- batches
function fillBatchKindSelect(select) {
  select.append(el("option", { value: "", text: "All platforms" }));
  for (const kind of UPGRADES) select.append(el("option", { value: kind, text: PLATFORMS[platformOf(kind)] }));
}
async function refreshBatches() {
  const id = state.batchId;
  const [batches, detail] = await Promise.all([
    api("upgrade-batches?limit=200"),
    id ? api("upgrade-batches/" + id).catch((error) => error) : null,
  ]);
  state.batches = batches;
  renderBatchList();
  if (id !== state.batchId) return;
  if (detail instanceof Error) {
    if (detail.status === 404) emptyDetail($("batch-detail"), "That batch does not exist.");
    else throw detail;
  } else if (detail) renderBatch(detail);
}
function renderBatchList() {
  const f = state.batchFilter;
  const shown = state.batches.filter(
    (b) =>
      (!f.kind || b.kind === f.kind) &&
      (!f.state || (f.state === "open") === BATCH_OPEN.includes(b.status)),
  );
  $("batch-count").textContent = `${shown.length} batch${shown.length === 1 ? "" : "es"}`;
  $("batch-list").replaceChildren(
    ...(shown.length
      ? shown.map((b) => {
          const c = counts(b.jobs);
          return el(
            "div",
            {
              class: `row s-${b.status}`,
              "aria-current": b.id === state.batchId ? "true" : null,
              onclick: () => go("batches", b.id),
            },
            el("a", { class: "title", href: "#batches/" + b.id, text: b.name }),
            el("span", "side", badge(b.status)),
            el("span", "sub", tag(b.kind), kindLabel(b.kind), el("span", null, `· ${b.device_count} devices ·`), when(b.created)),
            segmented(c),
            el("span", "note", countText(c)),
          );
        })
      : [el("p", "empty", f.state === "open" ? "No open batches." : "No batches match.")]),
  );
}
function renderBatch(batch) {
  const c = counts(batch.jobs);
  const closedStates = ["manually_completed", "failed", "cancelled", "closing", "completed"];
  const open = !closedStates.includes(batch.status);
  patch($("batch-detail"), [
    section("head", [batch.id, batch.status, batch.closed, batch.device_count], () => batchHead(batch)),
    section("progress", [batch.id, c], () => el("div", "box", segmented(c), el("div", "progress-line", countText(c)))),
    section("actions", [batch.id, open], () =>
      el(
        "div",
        "box",
        el("h2", null, "Batch actions"),
        el(
          "p",
          "hint",
          open
            ? "Jobs that have started (running, held for review or in recovery) get the action; jobs that have not started are cancelled and never run; finished jobs are left as they are."
            : "This batch is closed or finished. Act on its jobs one at a time from the list below.",
        ),
        open
          ? actionForm("upgrade-batches/" + batch.id, " batch", { complete: true, fail: true, cancel: true }, `every unfinished job in batch ${batch.name}`)
          : null,
      ),
    ),
    section("waves", [batch.id, batch.waves, batch.jobs.map((j) => [j.id, j.status, j.result?.progress?.percent, j.result?.progress?.step])], () =>
      batchWaves(batch),
    ),
    section("raw", [batch.id, batch.status, c], () =>
      el("div", "box", rememberedDetails("batch-record", "Full batch record (JSON)", () => el("pre", null, JSON.stringify(batch, null, 2)))),
    ),
  ]);
}
function batchHead(batch) {
  const windowText = [];
  if (batch.start_at) windowText.push("starts " + new Date(batch.start_at).toLocaleString());
  if (batch.latest_start_at) windowText.push("no later than " + new Date(batch.latest_start_at).toLocaleString());
  const closed = batch.closed;
  return el(
    "div",
    "detail-head",
    el("a", { class: "back link", href: "#batches", text: "← All batches" }),
    el("div", "title-line", el("h1", null, batch.name), badge(batch.status, true)),
    el(
      "div",
      "meta",
      el("span", null, tag(batch.kind), " ", kindLabel(batch.kind)),
      el("span", null, `${batch.device_count} devices in ${batch.waves.length} wave${batch.waves.length === 1 ? "" : "s"}`),
      batch.created ? el("span", null, "Created ", when(batch.created)) : null,
      windowText.length ? el("span", null, "Window: " + windowText.join(", ")) : null,
      batch.notify_email?.length ? el("span", null, "Reports to " + batch.notify_email.join(", ")) : null,
      el("span", null, "Batch ", el("span", { class: "mono", text: batch.id })),
    ),
    closed
      ? el(
          "p",
          "hint",
          `${ACTION_LABELS[closed.action]} by ${closed.operator || "an operator"}${closed.reason ? ": " + closed.reason : ""} (${new Date(closed.at).toLocaleString()})`,
        )
      : null,
    el(
      "div",
      "relations",
      el("button", { type: "button", class: "link", text: "List these jobs on the Jobs tab", onclick: () => showBatchJobs({ id: batch.id, name: batch.name }) }),
    ),
  );
}
function batchWaves(batch) {
  return el(
    "div",
    "waves",
    ...batch.waves.map((wave) => {
      const members = batch.jobs.filter((j) => j.wave === wave.wave);
      return el(
        "div",
        "box",
        el(
          "div",
          "wave-head",
          el("h2", null, `Wave ${wave.wave}`),
          el(
            "span",
            "muted",
            `${wave.completed} of ${wave.total} done · ${wave.running} running · ${wave.upgrade_at_a_time} at a time`,
          ),
        ),
        el(
          "div",
          "rows",
          ...members.map((job) => {
            const [note, warn] = jobNote(job);
            const progress = job.result?.progress;
            return el(
              "div",
              {
                class: `row s-${job.status}`,
                onclick: () => {
                  state.jobFilter = { search: "", kind: "", status: "", batch: { id: batch.id, name: batch.name } };
                  syncJobFilters();
                  go("jobs", job.id);
                },
              },
              el("a", { class: "title", href: "#jobs/" + job.id, text: deviceName(job.device) }),
              el("span", "side", badge(job.status)),
              note ? el("span", { class: "note" + (warn ? " warn" : ""), text: note }) : null,
              job.status === "running" && progress?.percent != null ? bar(progress.percent) : null,
            );
          }),
        ),
      );
    }),
  );
}

// ---------------------------------------------------------------- new request
function renderCatalog() {
  const groups = Object.entries(PLATFORMS).map(([platform, name]) => {
    const items = REQUESTS.filter((r) => r.platform === platform);
    return el(
      "div",
      "catalog-group",
      el("h3", null, name),
      el(
        "div",
        "rows",
        ...items.map((r) =>
          el(
            "a",
            {
              class: "row catalog-item",
              href: "#new/" + r.key,
              "aria-current": r.key === state.requestKey ? "true" : null,
            },
            el("span", null, r.title),
            r.batch ? el("span", { class: "tag", text: "waves" }) : r.plan ? el("span", { class: "tag", text: "preview" }) : null,
          ),
        ),
      ),
    );
  });
  $("catalog").replaceChildren(...groups);
}
function pretty(value) {
  return JSON.stringify(value, null, 2);
}
async function openapi() {
  if (!state.openapi) {
    const response = await fetch("openapi.json");
    if (!response.ok) throw new Error("Could not load the API schema");
    state.openapi = await response.json();
  }
  return state.openapi;
}
function renderComposer() {
  const r = REQUESTS.find((item) => item.key === state.requestKey) || REQUESTS[0];
  if (!state.drafts.has(r.key)) state.drafts.set(r.key, pretty(EXAMPLES[r.path] || {}));
  const editor = el("textarea", {
    rows: "22",
    spellcheck: "false",
    "aria-label": "Request JSON",
    value: state.drafts.get(r.key),
    oninput: () => state.drafts.set(r.key, editor.value),
  });
  const output = el("div", "composer-output");
  const about = el("p", "hint");
  openapi()
    .then((spec) => {
      const op = spec.paths["/api/v1/" + r.path]?.post;
      if (op) about.textContent = (op.description || op.summary || "").trim();
    })
    .catch(() => {});
  const parse = () => {
    try {
      return JSON.parse(editor.value);
    } catch (error) {
      message("The request is not valid JSON: " + error.message, true);
      return null;
    }
  };
  const preview = async () => {
    const body = parse();
    if (!body) return;
    try {
      const plan = await api(r.plan, "POST", body);
      output.replaceChildren(
        el(
          "div",
          "box",
          el("h2", null, "Preview: nothing was sent to a device"),
          plan.lock_key ? el("p", "hint", "Locks " + plan.lock_key + " while it runs.") : null,
          el("ol", "steps", ...(plan.steps || []).map((step) => el("li", null, humanize(step)))),
          rememberedDetails("plan-request", "Request as the server will run it", () => el("pre", null, pretty(plan.request))),
        ),
      );
    } catch (error) {
      output.replaceChildren(el("div", "box attention bad", el("h2", null, "The server refused this request"), el("p", null, error.message)));
    }
  };
  const submit = async (button) => {
    const body = parse();
    if (!body) return;
    const signature = r.path + JSON.stringify(body);
    if (signature !== state.submission.signature) state.submission = { signature, key: crypto.randomUUID() };
    button.disabled = true;
    try {
      const result = await api(r.path, "POST", body, r.inline ? undefined : state.submission.key);
      state.submission = { signature: "", key: "" };
      if (r.secret || body.credentials || body.aws_credentials) {
        // Requests that carry secrets are not left in the editor.
        state.drafts.delete(r.key);
        editor.value = "";
      }
      if (r.inline) {
        output.replaceChildren(el("div", "box", el("h2", null, "Result"), el("pre", null, pretty(result))));
      } else if (r.batch) {
        message(`Batch ${result.name} queued with ${result.device_count} devices.`);
        go("batches", result.id);
      } else {
        message("Job queued.");
        go("jobs", result.id);
      }
    } catch (error) {
      output.replaceChildren(el("div", "box attention bad", el("h2", null, "Not queued"), el("p", null, error.message)));
    } finally {
      button.disabled = false;
    }
  };
  const submitButton = el("button", { type: "button", class: "primary", text: r.inline ? "Compare" : r.batch ? "Queue batch" : "Queue job" });
  submitButton.onclick = () => submit(submitButton);
  $("composer").replaceChildren(
    el(
      "div",
      "detail-head",
      el("a", { class: "back link", href: "#new", text: "← All request types" }),
      el("div", "title-line", el("h1", null, `${PLATFORMS[r.platform]} · ${r.title}`)),
      el("div", "meta", el("span", { class: "mono", text: "POST /api/v1/" + r.path })),
      about,
    ),
    el(
      "div",
      "composer-tools",
      el("span", "muted", r.secret ? "Secrets in this request are cleared from the editor after it is queued." : "Edit the example, then preview or queue it."),
      el(
        "span",
        "buttons",
        el("button", {
          type: "button",
          text: "Reset to example",
          onclick: () => {
            editor.value = pretty(EXAMPLES[r.path] || {});
            state.drafts.set(r.key, editor.value);
          },
        }),
        el("button", {
          type: "button",
          text: "Tidy JSON",
          onclick: () => {
            const body = parse();
            if (body) editor.value = pretty(body);
          },
        }),
      ),
    ),
    editor,
    el(
      "div",
      "buttons",
      r.plan ? el("button", { type: "button", text: "Preview steps", onclick: preview }) : null,
      submitButton,
    ),
    output,
    el(
      "div",
      "box",
      rememberedDetails("fields", "Field reference", async () => {
        try {
          return fieldReference(await openapi(), r.path);
        } catch (error) {
          return el("p", "error", error.message);
        }
      }),
    ),
  );
}
function fieldReference(spec, path) {
  const schemas = spec.components.schemas;
  const resolve = (s) => (s?.$ref ? schemas[s.$ref.split("/").pop()] : s);
  const typeOf = (s) => {
    s = s || {};
    if (s.$ref) return s.$ref.split("/").pop();
    if (s.anyOf || s.oneOf) return (s.anyOf || s.oneOf).filter((x) => x.type !== "null").map(typeOf).join(" or ");
    if (s.enum) return s.enum.map((v) => JSON.stringify(v)).join(" | ");
    if (s.const !== undefined) return JSON.stringify(s.const);
    if (s.type === "array") return "list of " + typeOf(s.items);
    if (s.type === "object" && typeof s.additionalProperties === "object") return "map of " + typeOf(s.additionalProperties);
    return s.type || "any";
  };
  const nested = (s) => {
    s = s || {};
    if (s.$ref) return nested(resolve(s));
    for (const option of s.anyOf || s.oneOf || []) {
      const inner = nested(option);
      if (inner) return inner;
    }
    if (s.type === "array") return nested(s.items);
    if (s.type === "object" && typeof s.additionalProperties === "object") return nested(s.additionalProperties);
    return s.properties ? s : null;
  };
  const fields = (schema, depth, seen) => {
    const required = new Set(schema.required || []);
    return el(
      "div",
      "schema",
      ...Object.entries(schema.properties || {}).map(([name, prop]) => {
        const inner = depth < 4 ? nested(prop) : null;
        const text = [prop.description || resolve(prop)?.description, prop.default !== undefined ? "Default " + JSON.stringify(prop.default) + "." : null]
          .filter(Boolean)
          .join(" ");
        return el(
          "div",
          "field",
          el("span", "name", name, required.has(name) ? el("span", { class: "req", title: "Required", text: "required" }) : null),
          el("span", null, el("span", { class: "type", text: typeOf(prop) }), text ? el("div", null, text) : null),
          inner && !seen.has(inner)
            ? el("details", null, el("summary", null, "Fields of " + (inner.title || name)), fields(inner, depth + 1, new Set([...seen, inner])))
            : null,
        );
      }),
    );
  };
  const op = spec.paths["/api/v1/" + path]?.post;
  const root = resolve(op?.requestBody?.content?.["application/json"]?.schema);
  if (!root) return el("p", "hint", "No schema published for this request.");
  if (root.properties) return fields(root, 0, new Set([root]));
  const variants = (root.oneOf || root.anyOf || []).map(resolve).filter((v) => v?.properties);
  return el(
    "div",
    null,
    ...variants.map((variant) => el("details", null, el("summary", null, variant.title || "Variant"), fields(variant, 1, new Set([variant])))),
  );
}

// ---------------------------------------------------------------- system
async function refreshSystem() {
  const [workers, queues, credentials, alerts, webhooks, email] = await Promise.all([
    api("workers"),
    api("queues"),
    api("credentials"),
    api("host-keys/alerts?state=open"),
    api("webhooks"),
    api("email"),
  ]);
  const table = (headers, rows) =>
    el(
      "div",
      "table-wrap",
      el(
        "table",
        null,
        el("tr", null, ...headers.map((h) => el("th", null, h))),
        ...rows.map((row) => el("tr", null, ...row.map((cell) => el("td", null, cell ?? "—")))),
      ),
    );
  const panel = (title, ...children) => el("section", "panel", el("div", "panel-head", el("h2", null, title)), ...children);
  const wait = (s) => (s == null ? "—" : s < 120 ? `${Math.round(s)}s` : `${Math.round(s / 60)}m`);
  const delivery = (name, d) =>
    el(
      "dl",
      "facts",
      ...[
        [name, d.enabled ? "Enabled" : "Not configured"],
        ["Pending", String(d.pending)],
        ["Failed", String(d.failed)],
        ["Oldest pending", wait(d.oldest_pending_seconds)],
      ].flatMap(([k, v]) => [el("dt", null, k), el("dd", null, v)]),
    );
  $("system").replaceChildren(
    el(
      "div",
      "stack",
      panel(
        "Workers",
        workers.length
          ? table(
              ["Worker", "State", "Queues", "Release", "Job", "Heartbeat"],
              workers.map((w) => [
                w.id,
                el("span", {
                  class: "badge " + (w.online ? (w.job ? "running" : "succeeded") : "failed"),
                  text: w.online ? (w.job ? "Busy" : "Idle") : "Offline",
                }),
                w.queues.join(", "),
                w.version,
                w.job ? el("a", { href: "#jobs/" + w.job, text: w.job.slice(0, 8) }) : "idle",
                when(w.heartbeat),
              ]),
            )
          : el("p", "empty", "No worker has checked in."),
              ),
      panel(
        "Queues",
        table(
          ["Queue", "Due", "Scheduled", "Running", "Oldest wait", "Workers (busy)", "Fallback"],
          queues.map((q) => [q.queue, String(q.due), String(q.queued - q.due), String(q.running), wait(q.oldest_due_wait_seconds), `${q.workers} (${q.busy_workers})`, String(q.fallback_workers)]),
        ),
      ),
    ),
    el(
      "div",
      "stack",
      panel(
        "Changed SSH host keys",
        alerts.length
          ? table(
              ["Endpoint", "Device", "First seen", "Attempts"],
              alerts.map((a) => [a.endpoint, a.device, when(a.first_seen), String(a.attempts)]),
            )
          : el("p", "empty", "No open alerts."),
        el("p", "hint", "Check a changed key out of band, then trust it with POST /api/v1/host-keys/alerts/{id}/trust."),
      ),
      panel(
        "Credential profiles",
        credentials.length
          ? table(
              ["Profile", "Kind", "Priority", "Enabled", "Revision", "Updated"],
              credentials.map((c) => [c.id, c.kind, String(c.priority), c.enabled ? "yes" : "no", String(c.revision), when(c.updated)]),
            )
          : el("p", "empty", "No credential profiles are configured."),
        el("p", "hint", "Secrets are never shown. Change profiles with PUT /api/v1/credentials/{profile}."),
      ),
      panel("Notifications", delivery("Webhooks", webhooks), delivery("Email reports", email)),
    ),
  );
}

// ---------------------------------------------------------------- start up
function disconnect(text) {
  state.token = "";
  $("app").hidden = $("nav").hidden = $("pulse").hidden = true;
  $("login").hidden = false;
  if (text) message(text, true);
}
$("auth").onsubmit = async (event) => {
  event.preventDefault();
  state.token = $("token").value;
  try {
    state.devices = await api("devices");
    $("token").value = "";
    $("login").hidden = true;
    $("app").hidden = $("nav").hidden = $("pulse").hidden = false;
    route();
  } catch (error) {
    state.token = "";
    message(error.message, true);
  }
};
fillKindSelect($("job-kind"));
fillBatchKindSelect($("batch-kind"));
let searchTimer = null;
$("job-search").oninput = () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    state.jobFilter.search = $("job-search").value.trim();
    refresh();
  }, 300);
};
$("job-kind").onchange = () => {
  state.jobFilter.kind = $("job-kind").value;
  refresh();
};
$("job-status").onchange = () => {
  state.jobFilter.status = $("job-status").value;
  refresh();
};
$("batch-kind").onchange = () => {
  state.batchFilter.kind = $("batch-kind").value;
  renderBatchList();
};
$("batch-state").onchange = () => {
  state.batchFilter.state = $("batch-state").value;
  renderBatchList();
};
window.addEventListener("hashchange", () => state.token && route());
setInterval(refresh, 5000);
fetch("healthz")
  .then((response) => response.json())
  .then((health) => ($("version").textContent = health.version ? "v" + health.version : ""))
  .catch(() => {});
