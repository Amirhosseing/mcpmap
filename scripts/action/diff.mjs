#!/usr/bin/env node
// GitHub Action runner for Amirhosseing/mcpmap: scheduled baseline diff.
//
// Resolves a baseline inventory (explicit file or newest `mcpmap-baseline`
// artifact from the default branch), produces a fresh inventory with
// `mcpmap scan` inside an authorized scope file, runs `mcpmap diff`, fails when
// added/changed assets exceed thresholds, and optionally posts a Slack/webhook
// notification. Zero npm dependencies; Node 20+.
//
// Safety model (enforced by the mcpmap binary itself):
//   * default mode is "plan": passive discovery only, zero requests to targets;
//   * mode "active" passes --active, and mcpmap only probes when the scope file
//     also sets active_probing: true (otherwise it stays passive with a warning);
//   * the scope file must pass authorization validation (accepted, authorized_by,
//     contacts, unexpired valid_until) or mcpmap exits 1 before any discovery.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

const env = process.env;
const workspace = env.GITHUB_WORKSPACE || process.cwd();
const input = (name, fallback = "") => String(env[`INPUT_${name}`] ?? fallback).trim();
const boolInput = (name, fallback) => {
  const raw = String(env[`INPUT_${name}`] ?? "").trim().toLowerCase();
  if (raw === "") return fallback;
  return !["false", "0", "no", "off"].includes(raw);
};

const version = input("VERSION", "0.6.0").replace(/^v/, "");
const binaryInput = input("BINARY");
const scopeRel = input("SCOPE_FILE");
const mode = input("MODE", "plan").toLowerCase();
const baselineRel = input("BASELINE_FILE");
const baselineArtifact = input("BASELINE_ARTIFACT", "mcpmap-baseline") || "mcpmap-baseline";
const inventoryRel = input("INVENTORY_FILE", "mcpmap-inventory.json") || "mcpmap-inventory.json";
const diffRel = input("DIFF_FILE", "mcpmap-diff.json") || "mcpmap-diff.json";
const reportRel = input("REPORT_FILE", "mcpmap-report.json") || "mcpmap-report.json";
const passiveFixtureRel = input("PASSIVE_FIXTURE");
const offline = boolInput("OFFLINE", false);
const ctCacheRel = input("CT_CACHE");
const auditRel = input("AUDIT_FILE");
const nowInput = input("NOW");
const maxAddedRaw = input("MAX_ADDED", "0");
const maxChangedRaw = input("MAX_CHANGED", "0");
const webhookUrl = input("WEBHOOK_URL");
const dryRun = boolInput("DRY_RUN", false);
const defaultBranch = input("DEFAULT_BRANCH");
const apiUrl = (env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "");
const repository = env.GITHUB_REPOSITORY || "";
const ghToken = env.GITHUB_TOKEN || "";
const webhookRetries = 3;
const webhookTimeoutMs = 10000;
const tempDirs = [];

function log(msg) {
  process.stdout.write(msg + "\n");
}
function warn(msg) {
  process.stdout.write(`::warning::mcpmap: ${msg}\n`);
}
function setOutput(key, value) {
  if (!env.GITHUB_OUTPUT) return;
  fs.appendFileSync(env.GITHUB_OUTPUT, `${key}=${value}\n`);
}

function parseThreshold(name, raw) {
  if (!/^\d+$/.test(raw)) throw new Error(`invalid ${name} ${JSON.stringify(raw)} (want a non-negative integer)`);
  return Number.parseInt(raw, 10);
}

// ---------- binary resolution ----------

function platformTag() {
  const osMap = { linux: "linux", darwin: "darwin", win32: "windows" };
  const archMap = { x64: "amd64", arm64: "arm64" };
  const osName = osMap[process.platform];
  const arch = archMap[process.arch];
  if (!osName || !arch) throw new Error(`unsupported platform ${process.platform}/${process.arch}`);
  if (osName === "windows" && arch !== "amd64") throw new Error(`no MCPMap release archive for ${osName}/${arch}`);
  return { osName, arch, ext: osName === "windows" ? "zip" : "tar.gz" };
}

function binaryIn(dir) {
  for (const name of ["mcpmap", "mcpmap.exe"]) {
    const candidate = path.join(dir, name);
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function download(url, dest, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 6) {
      reject(new Error("too many redirects downloading " + url));
      return;
    }
    const req = https.get(url, { headers: { "User-Agent": "mcpmap-action" } }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        download(new URL(res.headers.location, url).toString(), dest, redirects + 1).then(resolve, reject);
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode} downloading ${url}`));
        return;
      }
      const out = fs.createWriteStream(dest);
      out.on("error", reject);
      out.on("finish", () => out.close(() => resolve()));
      res.pipe(out);
    });
    req.on("error", reject);
  });
}

function sha256File(file) {
  const hash = createHash("sha256");
  const fd = fs.openSync(file, "r");
  try {
    const buf = Buffer.alloc(1 << 20);
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      hash.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

async function ensureBinary() {
  if (binaryInput) {
    const p = path.resolve(workspace, binaryInput);
    if (!fs.existsSync(p)) throw new Error(`binary input ${p} does not exist`);
    log(`Using local mcpmap binary: ${p}`);
    return p;
  }
  if (!/^[0-9A-Za-z._-]+$/.test(version)) throw new Error(`invalid version ${JSON.stringify(version)}`);
  const { osName, arch, ext } = platformTag();
  const cacheRoot = path.join(os.tmpdir(), "mcpmap-action-cache", version, `${osName}-${arch}`);
  const cached = binaryIn(cacheRoot);
  if (cached) {
    log(`Using cached MCPMap ${version} binary: ${cached}`);
    return cached;
  }
  const asset = `mcpmap_${version}_${osName}_${arch}.${ext}`;
  const base = `https://github.com/Amirhosseing/mcpmap/releases/download/v${version}`;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcpmap-action-"));
  try {
    const archive = path.join(tmp, asset);
    const sumsFile = path.join(tmp, "checksums.txt");
    log(`Downloading ${base}/${asset}`);
    await Promise.all([download(`${base}/${asset}`, archive), download(`${base}/checksums.txt`, sumsFile)]);
    const sums = new Map();
    for (const line of fs.readFileSync(sumsFile, "utf8").split(/\r?\n/)) {
      const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
      if (m) sums.set(path.basename(m[2].trim()), m[1].toLowerCase());
    }
    const want = sums.get(asset);
    if (!want) throw new Error(`checksums.txt for v${version} has no entry for ${asset}`);
    const got = sha256File(archive);
    if (got !== want) throw new Error(`SHA-256 mismatch for ${asset}: got ${got}, want ${want}`);
    log(`Verified ${asset} (sha256 ${got.slice(0, 16)}…)`);
    const extractDir = path.join(tmp, "extract");
    fs.mkdirSync(extractDir, { recursive: true });
    const tarArgs = ext === "zip" ? ["-xf", archive, "-C", extractDir] : ["-xzf", archive, "-C", extractDir];
    const tar = spawnSync("tar", tarArgs, { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" });
    if (tar.error || tar.status !== 0) {
      const tail = String((tar.stderr || "") + (tar.stdout || "")).trim().split(/\r?\n/).slice(-4).join(" | ");
      throw new Error(`cannot extract ${asset} with tar (${tar.error ? tar.error.message : "exit " + tar.status}): ${tail}`);
    }
    const entries = fs.readdirSync(extractDir).filter((n) => fs.statSync(path.join(extractDir, n)).isDirectory());
    if (entries.length !== 1) throw new Error(`unexpected archive layout in ${asset}`);
    fs.mkdirSync(path.dirname(cacheRoot), { recursive: true });
    try {
      fs.renameSync(path.join(extractDir, entries[0]), cacheRoot);
    } catch (err) {
      if (!binaryIn(cacheRoot)) throw err;
    }
    const bin = binaryIn(cacheRoot);
    if (!bin) throw new Error(`archive ${asset} does not contain an mcpmap binary`);
    return bin;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// ---------- baseline artifact download ----------

function apiHeaders() {
  return {
    Authorization: `Bearer ${ghToken}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "mcpmap-action",
  };
}

// extractZip extracts stored/deflate entries of a zip archive with Node zlib
// only, confining paths to destDir and bounding entry sizes.
function extractZip(zipPath, destDir) {
  const buf = fs.readFileSync(zipPath);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("invalid zip: end of central directory not found");
  const total = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (total > 512) throw new Error("zip has too many entries");
  if (cdOffset + cdSize > buf.length) throw new Error("invalid zip: central directory out of range");
  const root = path.resolve(destDir);
  let p = cdOffset;
  let totalOut = 0;
  for (let n = 0; n < total; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new Error("invalid zip: bad central directory entry");
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const uncompSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith("/")) continue;
    if (!name || name.includes("\0") || name.startsWith("/") || name.includes("\\") || /^[A-Za-z]:/.test(name)) {
      throw new Error("invalid zip entry path");
    }
    const parts = name.split("/");
    if (parts.some((seg) => seg === ".." || seg === "." || seg === "")) throw new Error("invalid zip entry path");
    if (uncompSize > 32 * 1024 * 1024) throw new Error("zip entry too large");
    totalOut += uncompSize;
    if (totalOut > 64 * 1024 * 1024) throw new Error("zip contents too large");
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50) throw new Error("invalid zip: bad local header");
    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > buf.length) throw new Error("invalid zip: entry data out of range");
    const raw = buf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) data = Buffer.from(raw);
    else if (method === 8) data = zlib.inflateRawSync(raw, { maxOutputLength: uncompSize + 1 });
    else throw new Error(`unsupported zip compression method ${method}`);
    if (data.length !== uncompSize) throw new Error("zip entry size mismatch");
    const outPath = path.resolve(root, ...parts);
    if (!outPath.startsWith(root + path.sep)) throw new Error("zip entry escapes destination");
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, data);
  }
}

function findInventoryFile(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      const nested = findInventoryFile(p);
      if (nested) return nested;
    } else if (ent.name.endsWith(".json")) {
      try {
        const doc = JSON.parse(fs.readFileSync(p, "utf8"));
        if (doc && doc.schema === "mcpmap.inventory/v1" && Array.isArray(doc.assets)) return p;
      } catch {
        /* not an inventory */
      }
    }
  }
  return "";
}

async function downloadBaselineArtifact() {
  if (!repository || !ghToken) {
    warn(`baseline artifact "${baselineArtifact}" skipped (missing GITHUB_REPOSITORY or GITHUB_TOKEN)`);
    return "";
  }
  try {
    const headers = apiHeaders();
    let branch = defaultBranch;
    if (!branch) {
      const repoRes = await fetch(`${apiUrl}/repos/${repository}`, { headers });
      if (repoRes.ok) {
        const repoDoc = await repoRes.json();
        branch = (repoDoc && repoDoc.default_branch) || "";
      }
    }
    let chosen = null;
    for (let page = 1; page <= 3 && !chosen; page++) {
      const res = await fetch(
        `${apiUrl}/repos/${repository}/actions/artifacts?name=${encodeURIComponent(baselineArtifact)}&per_page=50&page=${page}`,
        { headers },
      );
      if (!res.ok) throw new Error(`list artifacts returned HTTP ${res.status}`);
      const data = await res.json();
      const list = Array.isArray(data.artifacts) ? data.artifacts : [];
      const candidates = list
        .filter((a) => a && !a.expired && (!branch || !a.workflow_run || a.workflow_run.head_branch === branch))
        .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")) || (b.id || 0) - (a.id || 0));
      chosen = candidates[0] || null;
      if (list.length < 50) break;
    }
    if (!chosen) {
      log(`No baseline artifact "${baselineArtifact}" found${branch ? ` for ${branch}` : ""}; continuing without a baseline`);
      return "";
    }
    const zipRes = await fetch(`${apiUrl}/repos/${repository}/actions/artifacts/${chosen.id}/zip`, { headers, redirect: "follow" });
    if (!zipRes.ok) throw new Error(`download artifact returned HTTP ${zipRes.status}`);
    const bytes = Buffer.from(await zipRes.arrayBuffer());
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcpmap-baseline-"));
    tempDirs.push(tmp);
    const zipPath = path.join(tmp, "baseline.zip");
    fs.writeFileSync(zipPath, bytes);
    const extractDir = path.join(tmp, "extract");
    fs.mkdirSync(extractDir, { recursive: true });
    extractZip(zipPath, extractDir);
    const inv = findInventoryFile(extractDir);
    if (!inv) throw new Error("baseline artifact does not contain an mcpmap.inventory/v1 inventory");
    const sha = chosen.workflow_run && chosen.workflow_run.head_sha ? `, commit ${String(chosen.workflow_run.head_sha).slice(0, 7)}` : "";
    log(`Using baseline artifact "${baselineArtifact}" (id ${chosen.id}${sha})`);
    return inv;
  } catch (err) {
    warn(`could not download baseline artifact "${baselineArtifact}": ${err.message}; continuing without a baseline`);
    return "";
  }
}

// ---------- webhook ----------

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// postWebhook sends a Slack-compatible JSON payload with bounded retries.
// It never throws: delivery failures are non-fatal warnings (unless dry-run,
// in which case nothing is sent at all).
async function postWebhook(payload) {
  if (!webhookUrl) return "skipped";
  if (dryRun) {
    log("dry-run: webhook not sent (payload preview below)");
    log(JSON.stringify(payload, null, 2));
    return "dry-run";
  }
  let lastError = "";
  for (let attempt = 1; attempt <= webhookRetries; attempt++) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), webhookTimeoutMs);
      let res;
      try {
        res = await fetch(webhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json", "User-Agent": "mcpmap-action" },
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }
      if (res.ok) {
        log(`Webhook delivered (HTTP ${res.status}, attempt ${attempt}/${webhookRetries})`);
        return `ok:${res.status}`;
      }
      lastError = `HTTP ${res.status}`;
      // 4xx other than 429 will not succeed on retry.
      if (res.status >= 400 && res.status < 500 && res.status !== 429) break;
    } catch (err) {
      lastError = err && err.name === "AbortError" ? "timeout" : err && err.message ? err.message : String(err);
    }
    if (attempt < webhookRetries) await sleep(attempt === 1 ? 500 : 1500);
  }
  warn(`webhook delivery failed after retries (${lastError}); continuing`);
  return `failed:${lastError}`;
}

// ---------- diff evaluation ----------

function readJSON(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function summarize(diff, inventory, baselineUsed) {
  const added = Array.isArray(diff && diff.added) ? diff.added.length : 0;
  const removed = Array.isArray(diff && diff.removed) ? diff.removed.length : 0;
  const changed = Array.isArray(diff && diff.changed) ? diff.changed.length : 0;
  const assets = inventory && Array.isArray(inventory.assets) ? inventory.assets.length : 0;
  return {
    added,
    removed,
    changed,
    assets,
    baselineUsed,
    baselineGeneratedAt: (diff && diff.baseline_generated_at) || "",
    currentGeneratedAt: (diff && diff.current_generated_at) || (inventory && inventory.generated_at) || "",
    addedAssets: (diff && Array.isArray(diff.added) ? diff.added : []).slice(0, 20).map((a) => ({ url: a.url, kind: a.kind, state: a.state })),
    changedAssets: (diff && Array.isArray(diff.changed) ? diff.changed : []).slice(0, 20).map((c) => ({ url: c.url, kind: c.kind, changes: c.changes })),
  };
}

function buildSummaryMarkdown(s, verdict, meta) {
  const lines = [];
  lines.push("### MCPMap baseline diff", "");
  lines.push("| Added | Removed | Changed | Assets |", "|---:|---:|---:|---:|");
  lines.push(`| ${s.added} | ${s.removed} | ${s.changed} | ${s.assets} |`);
  lines.push("");
  lines.push(
    `Mode: \`${meta.mode}\` · baseline: ${s.baselineUsed ? "yes" : "none (every asset counts as added)"} · ` +
      `thresholds: added ≤ ${meta.maxAdded}, changed ≤ ${meta.maxChanged} · verdict: **${verdict.failed ? "FAIL" : "PASS"}**` +
      (meta.dryRun ? " (dry-run: not enforced)" : ""),
  );
  if (s.addedAssets.length) {
    lines.push("", "Added assets:", "");
    for (const a of s.addedAssets) lines.push(`- \`${a.url}\` (${a.kind}, ${a.state})`);
  }
  if (s.changedAssets.length) {
    lines.push("", "Changed assets:", "");
    for (const c of s.changedAssets) lines.push(`- \`${c.url}\` (${c.kind}): ${(c.changes || []).join("; ")}`);
  }
  lines.push("", "_Generated by [MCPMap](https://github.com/Amirhosseing/mcpmap)._", "");
  return lines.join("\n");
}

async function main() {
  if (!["plan", "passive", "active"].includes(mode)) {
    throw new Error(`invalid mode ${JSON.stringify(mode)} (use plan, passive or active)`);
  }
  if (!scopeRel) throw new Error("scope-file is required (an authorized mcpmap scope YAML/JSON file)");
  const scopePath = path.resolve(workspace, scopeRel);
  if (!fs.existsSync(scopePath)) throw new Error(`scope-file ${scopeRel} does not exist`);
  const maxAdded = parseThreshold("max-added", maxAddedRaw);
  const maxChanged = parseThreshold("max-changed", maxChangedRaw);
  if (nowInput && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$/.test(nowInput)) {
    throw new Error(`invalid now ${JSON.stringify(nowInput)} (want RFC3339)`);
  }

  // Resolve the baseline before producing the new inventory.
  let baselinePath = "";
  if (baselineRel) {
    baselinePath = path.resolve(workspace, baselineRel);
    if (!fs.existsSync(baselinePath)) throw new Error(`baseline-file ${baselineRel} does not exist`);
    log(`Using baseline file: ${baselineRel}`);
  } else {
    baselinePath = await downloadBaselineArtifact();
  }

  const bin = await ensureBinary();
  const inventoryPath = path.resolve(workspace, inventoryRel);
  const diffPath = path.resolve(workspace, diffRel);
  const reportPath = path.resolve(workspace, reportRel);
  for (const p of [inventoryPath, diffPath, reportPath]) fs.mkdirSync(path.dirname(p), { recursive: true });

  const scanArgs = ["scan", "--scope", scopePath, "--out", "json", "--output", reportPath, "--save-inventory", inventoryPath, "--fail-on", "none"];
  if (mode === "plan") scanArgs.push("--plan-only");
  if (mode === "active") scanArgs.push("--active");
  if (passiveFixtureRel) scanArgs.push("--passive-fixture", path.resolve(workspace, passiveFixtureRel));
  if (offline) scanArgs.push("--offline");
  if (ctCacheRel) scanArgs.push("--ct-cache", path.resolve(workspace, ctCacheRel));
  if (auditRel) scanArgs.push("--audit", path.resolve(workspace, auditRel));
  if (nowInput) scanArgs.push("--now", nowInput);
  if (baselinePath) scanArgs.push("--baseline", baselinePath);
  log(`Running: ${path.basename(bin)} ${scanArgs.join(" ")}`);
  const scan = spawnSync(bin, scanArgs, { cwd: workspace, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (scan.stdout) process.stdout.write(scan.stdout);
  if (scan.stderr) process.stderr.write(scan.stderr);
  if (scan.error) throw new Error(`mcpmap scan failed to start: ${scan.error.message}`);
  if (scan.status !== 0) {
    // 1 = usage/scope/signature/integrity error; 2 is excluded by --fail-on none.
    throw new Error(`mcpmap scan exited ${scan.status} (invalid/unauthorized scope or setup error); refusing to continue`);
  }
  const inventory = readJSON(inventoryPath);
  if (!inventory || inventory.schema !== "mcpmap.inventory/v1") throw new Error("mcpmap scan did not write a mcpmap.inventory/v1 inventory");
  const report = readJSON(reportPath);
  const effectiveMode = (report && report.mode) || mode;

  // Baseline diff with `mcpmap diff`.
  let diff = null;
  const baselineUsed = Boolean(baselinePath && fs.existsSync(baselinePath));
  if (baselineUsed) {
    const diffArgs = ["diff", baselinePath, inventoryPath, "--out", "json", "--output", diffPath];
    log(`Running: ${path.basename(bin)} diff <baseline> ${inventoryRel} --out json`);
    const dr = spawnSync(bin, diffArgs, { cwd: workspace, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    if (dr.stderr) process.stderr.write(dr.stderr);
    if (dr.error) throw new Error(`mcpmap diff failed to start: ${dr.error.message}`);
    if (dr.status !== 0) throw new Error(`mcpmap diff exited ${dr.status} (invalid baseline or inventory)`);
    diff = readJSON(diffPath);
    if (!diff) throw new Error("mcpmap diff did not write a JSON diff");
  } else {
    // No baseline: every current asset is new.
    diff = { added: (inventory.assets || []).map((a) => ({ url: a.url, kind: a.kind, state: a.state })), removed: [], changed: [], current_generated_at: inventory.generated_at || "" };
    fs.writeFileSync(diffPath, JSON.stringify(diff, null, 2) + "\n");
  }
  const s = summarize(diff, inventory, baselineUsed);
  const verdict = { failed: s.added > maxAdded || s.changed > maxChanged };
  // In dry-run nothing is enforced: the verdict is reported, the exit code is 0.
  const dryRunEffective = dryRun;
  const markdown = buildSummaryMarkdown(s, verdict, { mode: effectiveMode, maxAdded, maxChanged, dryRun: dryRunEffective });
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, markdown + "\n");
  log(markdown);

  // Webhook notification (non-fatal, bounded retries, skipped in dry-run).
  const payload = {
    text:
      `MCPMap baseline diff (${repository || "local"}, mode ${effectiveMode}): ` +
      `added=${s.added} removed=${s.removed} changed=${s.changed} assets=${s.assets} -> ` +
      `${verdict.failed ? "THRESHOLD EXCEEDED" : "within thresholds"}` +
      (dryRunEffective ? " [dry-run]" : ""),
    source: "mcpmap",
    mode: effectiveMode,
    engagement: inventory.engagement || "",
    repository,
    dry_run: dryRunEffective,
    failed: verdict.failed,
    thresholds: { max_added: maxAdded, max_changed: maxChanged },
    summary: { added: s.added, removed: s.removed, changed: s.changed, assets: s.assets, baseline_used: baselineUsed },
    added: s.addedAssets,
    changed: s.changedAssets,
  };
  const webhookStatus = await postWebhook(payload);

  setOutput("inventory-file", inventoryRel);
  setOutput("diff-file", diffRel);
  setOutput("report-file", reportRel);
  setOutput("baseline-used", baselineUsed ? "true" : "false");
  setOutput("mode", effectiveMode);
  setOutput("added", String(s.added));
  setOutput("removed", String(s.removed));
  setOutput("changed", String(s.changed));
  setOutput("assets", String(s.assets));
  setOutput("would-fail", verdict.failed ? "true" : "false");
  setOutput("webhook-status", webhookStatus);

  for (const dir of tempDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  }

  if (dryRunEffective) {
    log(`Dry run: ${verdict.failed ? "thresholds WOULD fail" : "thresholds would pass"}; exiting 0 without posting webhook`);
    setOutput("exit-code", "0");
    process.exit(0);
  }
  if (verdict.failed) {
    process.stdout.write(
      `::error::mcpmap: baseline diff exceeded thresholds (added ${s.added} > ${maxAdded} or changed ${s.changed} > ${maxChanged})\n`,
    );
    setOutput("exit-code", "2");
    process.exit(2);
  }
  log("MCPMap baseline diff within thresholds");
  setOutput("exit-code", "0");
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`mcpmap action error: ${err && err.message ? err.message : String(err)}\n`);
  setOutput("exit-code", "1");
  process.exit(1);
});
