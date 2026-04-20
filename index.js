#!/usr/bin/env node

/**
 * IMAP -> Webhook high-scale single-file app
 *
 * Requires Node.js 18+
 *
 * Suggested packages:
 *   npm i express imapflow mailparser better-sqlite3 dotenv
 *
 * Optional env loading:
 *   npm i dotenv
 *
 * Example run:
 *   node imap_webhook_single_file_app.js
 *
 * Notes:
 * - This is intentionally kept in one file because you asked for all code in one place.
 * - It supports env-backed accounts or SQLite-backed accounts.
 * - It supports connect-all or limited-number-of-accounts mode.
 * - It keeps IMAP listeners persistent with reconnect logic.
 * - It parses incoming mail and forwards normalized payloads to per-account webhooks.
 * - It stores dedupe and failures in SQLite for restart safety.
 * - It opens mailboxes read-only and does not mark messages as seen.
 */

"use strict";

try {
  require("dotenv").config();
} catch (_) {
  // dotenv is optional
}

const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { ImapFlow } = require("imapflow");
const { simpleParser } = require("mailparser");
const Database = require("better-sqlite3");

// -----------------------------
// Utility helpers
// -----------------------------

function nowIso() {
  return new Date().toISOString();
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function toBool(value, defaultValue = false) {
  if (value === undefined || value === null || value === "")
    return defaultValue;
  const normalized = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "y", "on"].includes(normalized)) return true;
  if (["false", "0", "no", "n", "off"].includes(normalized)) return false;
  throw new Error(`Invalid boolean value: ${value}`);
}

function toInt(value, defaultValue, min = undefined, max = undefined) {
  const finalValue =
    value === undefined || value === null || value === ""
      ? defaultValue
      : Number(value);
  if (!Number.isInteger(finalValue)) {
    throw new Error(`Invalid integer value: ${value}`);
  }
  if (min !== undefined && finalValue < min) {
    throw new Error(`Integer value ${finalValue} below minimum ${min}`);
  }
  if (max !== undefined && finalValue > max) {
    throw new Error(`Integer value ${finalValue} above maximum ${max}`);
  }
  return finalValue;
}

function isHttpsUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch (_) {
    return false;
  }
}

function maskSecret(value) {
  if (!value) return "";
  const str = String(value);
  if (str.length <= 6) return "***";
  return `${str.slice(0, 2)}***${str.slice(-2)}`;
}

function safeJsonParse(raw, fallback = null) {
  try {
    return JSON.parse(raw);
  } catch (_) {
    return fallback;
  }
}

function jitteredDelay(baseMs, attempt, maxMs = 60000) {
  const exp = Math.min(maxMs, baseMs * Math.pow(2, Math.max(0, attempt - 1)));
  const jitter = Math.floor(Math.random() * Math.floor(exp * 0.3 + 1));
  return Math.min(maxMs, exp + jitter);
}

function stableSortAccounts(accounts) {
  return [...accounts].sort((a, b) => {
    const aKey = String(a.account_id || a.email || "");
    const bKey = String(b.account_id || b.email || "");
    return aKey.localeCompare(bKey);
  });
}

function checksumBuffer(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function hmacHex(secret, body) {
  return crypto.createHmac("sha256", secret).update(body).digest("hex");
}

function serializeError(error) {
  if (!error) return { message: "Unknown error" };
  return {
    name: error.name,
    message: error.message,
    stack: error.stack,
    code: error.code,
    status: error.status,
  };
}

function normalizeEmailAddresses(addressObj) {
  if (!addressObj || !Array.isArray(addressObj.value)) return [];
  return addressObj.value.map((entry) => ({
    name: entry.name || "",
    address: entry.address || "",
  }));
}

// -----------------------------
// Logger
// -----------------------------

const LOG_LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };

function createLogger(levelName) {
  const current = LOG_LEVELS[levelName] || LOG_LEVELS.info;

  function log(level, message, meta = undefined) {
    if ((LOG_LEVELS[level] || 999) < current) return;
    const payload = {
      ts: nowIso(),
      level,
      message,
    };
    if (meta !== undefined) payload.meta = meta;
    if (level === "error") {
      console.error(JSON.stringify(payload));
    } else {
      console.log(JSON.stringify(payload));
    }
  }

  return {
    debug: (message, meta) => log("debug", message, meta),
    info: (message, meta) => log("info", message, meta),
    warn: (message, meta) => log("warn", message, meta),
    error: (message, meta) => log("error", message, meta),
  };
}

// -----------------------------
// Config loading
// -----------------------------

function loadConfig() {
  const config = {
    APP_PORT: toInt(process.env.APP_PORT, 3000, 1, 65535),
    LOG_LEVEL: process.env.LOG_LEVEL || "info",

    USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS: toBool(
      process.env.USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS,
      false,
    ),

    CONNECT_ALL_IAMP_ACCOUNTS: toBool(
      process.env.CONNECT_ALL_IAMP_ACCOUNTS,
      true,
    ),

    IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP: toInt(
      process.env.IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP,
      100,
      1,
    ),

    IMAP_ACCOUNTS_JSON: process.env.IMAP_ACCOUNTS_JSON || "[]",
    SQLITE_DB_PATH:
      process.env.SQLITE_DB_PATH || path.join(process.cwd(), "data", "app.db"),
    DB_POLL_INTERVAL_MS: toInt(process.env.DB_POLL_INTERVAL_MS, 30000, 5000),

    MAX_PARSE_CONCURRENCY: toInt(process.env.MAX_PARSE_CONCURRENCY, 10, 1),
    MAX_DELIVERY_CONCURRENCY: toInt(
      process.env.MAX_DELIVERY_CONCURRENCY,
      20,
      1,
    ),
    WEBHOOK_TIMEOUT_MS: toInt(process.env.WEBHOOK_TIMEOUT_MS, 10000, 1000),
    WEBHOOK_MAX_RETRIES: toInt(process.env.WEBHOOK_MAX_RETRIES, 5, 0),
    WEBHOOK_RETRY_BASE_MS: toInt(process.env.WEBHOOK_RETRY_BASE_MS, 1000, 100),
    GLOBAL_FAILURE_WEBHOOK_URL: process.env.GLOBAL_FAILURE_WEBHOOK_URL || "",

    ACCOUNT_CONNECT_BATCH_SIZE: toInt(
      process.env.ACCOUNT_CONNECT_BATCH_SIZE,
      25,
      1,
    ),
    MAX_CONCURRENT_RECONNECTS: toInt(
      process.env.MAX_CONCURRENT_RECONNECTS,
      20,
      1,
    ),
    MAX_MESSAGE_SIZE_MB: toInt(process.env.MAX_MESSAGE_SIZE_MB, 20, 1),
    INTERNAL_QUEUE_MAX_SIZE: toInt(
      process.env.INTERNAL_QUEUE_MAX_SIZE,
      5000,
      1,
    ),

    WEBHOOK_SIGNING_SECRET: process.env.WEBHOOK_SIGNING_SECRET || "",
    HEALTH_AUTH_TOKEN: process.env.HEALTH_AUTH_TOKEN || "",
  };

  if (
    !config.CONNECT_ALL_IAMP_ACCOUNTS &&
    !config.IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP
  ) {
    throw new Error(
      "IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP is required when CONNECT_ALL_IAMP_ACCOUNTS=false",
    );
  }

  if (
    config.GLOBAL_FAILURE_WEBHOOK_URL &&
    !isHttpsUrl(config.GLOBAL_FAILURE_WEBHOOK_URL)
  ) {
    throw new Error("GLOBAL_FAILURE_WEBHOOK_URL must be a valid URL");
  }

  return config;
}

function normalizeAccount(input) {
  if (!input || typeof input !== "object") {
    throw new Error("Account must be an object");
  }

  const normalized = {
    account_id: String(input.account_id || "").trim(),
    email: String(input.email || "").trim(),
    password: String(input.password || "").trim(),
    host: String(input.host || "").trim(),
    port: Number(input.port),
    secure:
      typeof input.secure === "boolean"
        ? input.secure
        : toBool(input.secure, true),
    webhook_to_send_data: Array.isArray(input.webhook_to_send_data)
      ? input.webhook_to_send_data.map((u) => String(u).trim()).filter(Boolean)
      : [String(input.webhook_to_send_data || "").trim()].filter(Boolean),
    failure_webhook_url: String(input.failure_webhook_url || "").trim(),
    mailbox: String(input.mailbox || "INBOX").trim() || "INBOX",
    is_active:
      typeof input.is_active === "boolean"
        ? input.is_active
        : toBool(input.is_active, true),
    created_at: String(input.created_at || nowIso()),
    updated_at: String(input.updated_at || nowIso()),
  };

  if (!normalized.account_id) throw new Error("account_id is required");
  if (!normalized.email || !normalized.email.includes("@"))
    throw new Error(`Invalid email for account ${normalized.account_id}`);
  if (!normalized.password)
    throw new Error(
      `password is required for account ${normalized.account_id}`,
    );
  if (!normalized.host)
    throw new Error(`host is required for account ${normalized.account_id}`);
  if (!Number.isInteger(normalized.port) || normalized.port <= 0)
    throw new Error(`Invalid port for account ${normalized.account_id}`);
  if (!normalized.webhook_to_send_data.length) {
    throw new Error(
      `webhook_to_send_data is required for account ${normalized.account_id}`,
    );
  }
  for (const url of normalized.webhook_to_send_data) {
    if (!isHttpsUrl(url)) {
      throw new Error(
        `Invalid webhook_to_send_data URL "${url}" for account ${normalized.account_id}`,
      );
    }
  }
  if (
    normalized.failure_webhook_url &&
    !isHttpsUrl(normalized.failure_webhook_url)
  ) {
    throw new Error(
      `Invalid failure_webhook_url for account ${normalized.account_id}`,
    );
  }

  return normalized;
}

function ensureUniqueAccounts(accounts) {
  const ids = new Set();
  const emails = new Set();
  for (const acc of accounts) {
    if (ids.has(acc.account_id))
      throw new Error(`Duplicate account_id: ${acc.account_id}`);
    if (emails.has(acc.email)) throw new Error(`Duplicate email: ${acc.email}`);
    ids.add(acc.account_id);
    emails.add(acc.email);
  }
}

function selectAccounts(accounts, config) {
  const active = stableSortAccounts(accounts.filter((a) => a.is_active));
  if (config.CONNECT_ALL_IAMP_ACCOUNTS) return active;
  return active.slice(
    0,
    config.IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP,
  );
}

// -----------------------------
// SQLite bootstrap
// -----------------------------

function ensureDirForFile(filePath) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
}

function initDb(dbPath) {
  ensureDirForFile(dbPath);
  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.pragma("synchronous = NORMAL");

  db.exec(`
    CREATE TABLE IF NOT EXISTS imap_accounts (
      account_id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      host TEXT NOT NULL,
      port INTEGER NOT NULL,
      secure INTEGER NOT NULL DEFAULT 1,
      mailbox TEXT NOT NULL DEFAULT 'INBOX',
      webhook_to_send_data TEXT NOT NULL,
      failure_webhook_url TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS processed_messages (
      dedupe_key TEXT PRIMARY KEY,
      account_id TEXT NOT NULL,
      uid INTEGER NOT NULL,
      uidvalidity INTEGER NOT NULL,
      processed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS delivery_failures (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id TEXT NOT NULL,
      dedupe_key TEXT NOT NULL,
      target_webhook TEXT NOT NULL,
      retry_count INTEGER NOT NULL,
      error_message TEXT NOT NULL,
      first_attempt_at TEXT NOT NULL,
      final_attempt_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_processed_messages_account_id ON processed_messages(account_id);
    CREATE INDEX IF NOT EXISTS idx_delivery_failures_account_id ON delivery_failures(account_id);
  `);

  return db;
}

// -----------------------------
// Account sources
// -----------------------------

class EnvAccountSource {
  constructor(config) {
    this.config = config;
  }

  loadAccounts() {
    const parsed = safeJsonParse(this.config.IMAP_ACCOUNTS_JSON, null);
    if (!Array.isArray(parsed)) {
      throw new Error("IMAP_ACCOUNTS_JSON must be a JSON array");
    }
    const accounts = parsed.map(normalizeAccount);
    ensureUniqueAccounts(accounts);
    return accounts;
  }

  close() {}
}

class SqliteAccountSource {
  constructor(db) {
    this.db = db;
  }

  loadAccounts() {
    const rows = this.db
      .prepare(
        `
      SELECT
        account_id,
        email,
        password,
        host,
        port,
        secure,
        mailbox,
        webhook_to_send_data,
        failure_webhook_url,
        is_active,
        created_at,
        updated_at
      FROM imap_accounts
    `,
      )
      .all();

    const accounts = rows.map((row) =>
      normalizeAccount({
        ...row,
        secure: !!row.secure,
        is_active: !!row.is_active,
      }),
    );

    ensureUniqueAccounts(accounts);
    return accounts;
  }

  close() {}
}

// -----------------------------
// Dedupe store
// -----------------------------

class DedupeStore {
  constructor(db) {
    this.db = db;
    this.hasStmt = db.prepare(
      `SELECT 1 FROM processed_messages WHERE dedupe_key = ? LIMIT 1`,
    );
    this.insertStmt = db.prepare(`
      INSERT OR IGNORE INTO processed_messages (dedupe_key, account_id, uid, uidvalidity, processed_at)
      VALUES (?, ?, ?, ?, ?)
    `);
  }

  has(dedupeKey) {
    return !!this.hasStmt.get(dedupeKey);
  }

  markProcessed({ dedupeKey, accountId, uid, uidvalidity }) {
    this.insertStmt.run(dedupeKey, accountId, uid, uidvalidity, nowIso());
  }
}

// -----------------------------
// Failure store
// -----------------------------

class FailureStore {
  constructor(db) {
    this.db = db;
    this.insertStmt = db.prepare(`
      INSERT INTO delivery_failures (
        account_id,
        dedupe_key,
        target_webhook,
        retry_count,
        error_message,
        first_attempt_at,
        final_attempt_at,
        created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
  }

  insert(record) {
    this.insertStmt.run(
      record.account_id,
      record.dedupe_key,
      record.target_webhook,
      record.retry_count,
      record.error_message,
      record.first_attempt_at,
      record.final_attempt_at,
      nowIso(),
    );
  }
}

// -----------------------------
// Simple async queue with concurrency
// -----------------------------

class AsyncQueue {
  constructor({ name, concurrency, maxSize, logger }) {
    this.name = name;
    this.concurrency = concurrency;
    this.maxSize = maxSize;
    this.logger = logger;
    this.queue = [];
    this.running = 0;
    this.closed = false;
    this.processedCount = 0;
    this.failedCount = 0;
  }

  get size() {
    return this.queue.length;
  }

  get active() {
    return this.running;
  }

  async push(taskFn, meta = {}) {
    if (this.closed) {
      throw new Error(`Queue ${this.name} is closed`);
    }
    if (this.queue.length >= this.maxSize) {
      throw new Error(`Queue ${this.name} reached max size ${this.maxSize}`);
    }

    return new Promise((resolve, reject) => {
      this.queue.push({ taskFn, resolve, reject, meta });
      this.#drain();
    });
  }

  close() {
    this.closed = true;
  }

  async waitForIdle(timeoutMs = 30000) {
    const start = Date.now();
    while (
      (this.queue.length > 0 || this.running > 0) &&
      Date.now() - start < timeoutMs
    ) {
      await sleep(100);
    }
  }

  #drain() {
    while (
      !this.closed &&
      this.running < this.concurrency &&
      this.queue.length > 0
    ) {
      const item = this.queue.shift();
      this.running += 1;
      Promise.resolve()
        .then(() => item.taskFn())
        .then((result) => {
          this.processedCount += 1;
          item.resolve(result);
        })
        .catch((error) => {
          this.failedCount += 1;
          this.logger.error(`Queue task failed in ${this.name}`, {
            queue: this.name,
            error: serializeError(error),
            meta: item.meta,
          });
          item.reject(error);
        })
        .finally(() => {
          this.running -= 1;
          this.#drain();
        });
    }
  }
}

// -----------------------------
// Webhook delivery
// -----------------------------

function formatForDiscord(payload) {
  if (payload.type === "delivery_failure") {
    const orig = payload.original_event?.message || {};
    const subject = orig.subject || "(no subject)";
    const errorMsg = payload.final_error?.message || payload.final_error?.status || "unknown error";
    return {
      embeds: [{
        title: `Delivery Failed: ${subject.slice(0, 200)}`,
        color: 0xED4245,
        fields: [
          { name: "Account", value: (payload.account?.email || "—").slice(0, 256), inline: true },
          { name: "Failed URL", value: (payload.attempted_target_webhook || "—").slice(0, 256), inline: false },
          { name: "Error", value: String(errorMsg).slice(0, 256), inline: false },
          { name: "Attempts", value: String(payload.retry_count || "—"), inline: true },
        ],
        timestamp: payload.final_attempt_at,
      }],
    };
  }

  const msg = payload.message || {};
  const from = Array.isArray(msg.from) && msg.from.length
    ? msg.from.map((a) => a.address || a.name || String(a)).join(", ")
    : (msg.from?.address || msg.from?.text || "unknown");
  const to = Array.isArray(msg.to) && msg.to.length
    ? msg.to.map((a) => a.address || a.name || String(a)).join(", ")
    : (msg.to?.address || msg.to?.text || "");
  const subject = msg.subject || "(no subject)";
  const body = (msg.text || "").slice(0, 1000) || "(no body)";

  return {
    embeds: [{
      title: subject.slice(0, 256),
      description: body,
      color: 0x5865F2,
      fields: [
        { name: "From", value: from.slice(0, 256) || "—", inline: true },
        ...(to ? [{ name: "To", value: to.slice(0, 256), inline: true }] : []),
        { name: "Account", value: (payload.account?.email || "—").slice(0, 256), inline: true },
      ],
      timestamp: msg.date || msg.internalDate || payload.received_at,
      footer: { text: `UID ${msg.uid} · ${payload.account?.mailbox || "INBOX"}` },
    }],
  };
}

class WebhookClient {
  constructor(config, logger) {
    this.config = config;
    this.logger = logger;
  }

  async postJson(url, payload, headers = {}) {
    const controller = new AbortController();
    const timeout = setTimeout(
      () => controller.abort(),
      this.config.WEBHOOK_TIMEOUT_MS,
    );

    const outPayload = url.includes("discord.com/api/webhooks") ? formatForDiscord(payload) : payload;
    const body = JSON.stringify(outPayload, (_k, v) => typeof v === "bigint" ? v.toString() : v);
    const finalHeaders = {
      "content-type": "application/json",
      ...headers,
    };

    if (this.config.WEBHOOK_SIGNING_SECRET) {
      finalHeaders["x-webhook-signature-sha256"] = hmacHex(
        this.config.WEBHOOK_SIGNING_SECRET,
        body,
      );
    }

    try {
      const res = await fetch(url, {
        method: "POST",
        headers: finalHeaders,
        body,
        signal: controller.signal,
      });

      const text = await res.text().catch(() => "");
      return {
        ok: res.ok,
        status: res.status,
        text,
      };
    } finally {
      clearTimeout(timeout);
    }
  }

  isRetryableStatus(status) {
    if (status === 429) return true;
    if (status >= 500) return true;
    return false;
  }

  async deliverWithRetry({ url, payload, idempotencyKey, accountId }) {
    const firstAttemptAt = nowIso();
    let lastError = null;

    for (
      let attempt = 1;
      attempt <= this.config.WEBHOOK_MAX_RETRIES + 1;
      attempt += 1
    ) {
      try {
        const response = await this.postJson(url, payload, {
          "Idempotency-Key": idempotencyKey,
          "X-Account-Id": accountId,
        });

        if (response.ok) {
          return {
            success: true,
            attempts: attempt,
            firstAttemptAt,
            finalAttemptAt: nowIso(),
            response,
          };
        }

        const err = new Error(
          `Webhook responded with status ${response.status}`,
        );
        err.status = response.status;
        err.responseText = response.text;
        lastError = err;

        if (
          !this.isRetryableStatus(response.status) ||
          attempt > this.config.WEBHOOK_MAX_RETRIES
        ) {
          break;
        }
      } catch (error) {
        lastError = error;
        if (attempt > this.config.WEBHOOK_MAX_RETRIES) {
          break;
        }
      }

      const waitMs = jitteredDelay(this.config.WEBHOOK_RETRY_BASE_MS, attempt);
      this.logger.warn("Retrying webhook delivery", {
        accountId,
        url,
        attempt,
        waitMs,
        error: serializeError(lastError),
      });
      await sleep(waitMs);
    }

    return {
      success: false,
      attempts: this.config.WEBHOOK_MAX_RETRIES + 1,
      firstAttemptAt,
      finalAttemptAt: nowIso(),
      error: lastError,
    };
  }
}

// -----------------------------
// Payload builder
// -----------------------------

async function buildPayload({ account, source, parsed }) {
  const attachments = Array.isArray(parsed.attachments)
    ? parsed.attachments.map((att) => ({
        filename: att.filename || "",
        contentType: att.contentType || "",
        size: att.size || 0,
        contentId: att.contentId || null,
        checksum: Buffer.isBuffer(att.content)
          ? checksumBuffer(att.content)
          : null,
      }))
    : [];

  return {
    account: {
      account_id: account.account_id,
      email: account.email,
      host: account.host,
      mailbox: account.mailbox,
    },
    message: {
      messageId: parsed.messageId || source.messageId || "",
      subject: parsed.subject || source.envelope?.subject || "",
      date: parsed.date ? new Date(parsed.date).toISOString() : null,
      from: normalizeEmailAddresses(parsed.from),
      to: normalizeEmailAddresses(parsed.to),
      cc: normalizeEmailAddresses(parsed.cc),
      bcc: normalizeEmailAddresses(parsed.bcc),
      replyTo: normalizeEmailAddresses(parsed.replyTo),
      text: parsed.text || "",
      html: typeof parsed.html === "string" ? parsed.html : "",
      headers: Object.fromEntries(
        Array.from(parsed.headers?.entries?.() || []).map(([k, v]) => [
          k,
          String(v),
        ]),
      ),
      attachments,
      uid: source.uid,
      uidvalidity: source.uidvalidity,
      internalDate: source.internalDate
        ? new Date(source.internalDate).toISOString()
        : null,
      size: source.size || null,
      flags: Array.isArray(source.flags) ? source.flags : [],
    },
    received_at: nowIso(),
  };
}

// -----------------------------
// Failure router
// -----------------------------

class FailureRouter {
  constructor({ config, webhookClient, failureStore, logger }) {
    this.config = config;
    this.webhookClient = webhookClient;
    this.failureStore = failureStore;
    this.logger = logger;
  }

  async handleFailure({
    account,
    dedupeKey,
    originalPayload,
    deliveryResult,
    targetWebhook,
  }) {
    const failurePayload = {
      type: "delivery_failure",
      account: {
        account_id: account.account_id,
        email: account.email,
      },
      attempted_target_webhook: targetWebhook,
      retry_count: deliveryResult.attempts,
      first_attempt_at: deliveryResult.firstAttemptAt,
      final_attempt_at: deliveryResult.finalAttemptAt,
      final_error: serializeError(deliveryResult.error),
      original_event: originalPayload,
    };

    this.failureStore.insert({
      account_id: account.account_id,
      dedupe_key: dedupeKey,
      target_webhook: targetWebhook,
      retry_count: deliveryResult.attempts,
      error_message: JSON.stringify(serializeError(deliveryResult.error)),
      first_attempt_at: deliveryResult.firstAttemptAt,
      final_attempt_at: deliveryResult.finalAttemptAt,
    });

    const failureWebhook =
      account.failure_webhook_url || this.config.GLOBAL_FAILURE_WEBHOOK_URL;
    if (!failureWebhook) {
      this.logger.error(
        "No failure webhook configured, recorded as dead-letter only",
        {
          accountId: account.account_id,
          dedupeKey,
          targetWebhook,
        },
      );
      return;
    }

    try {
      const result = await this.webhookClient.postJson(
        failureWebhook,
        failurePayload,
        {
          "X-Failure-Event": "true",
        },
      );
      if (!result.ok) {
        this.logger.error("Failure webhook responded with non-OK status", {
          accountId: account.account_id,
          failureWebhook,
          status: result.status,
          text: result.text,
        });
      }
    } catch (error) {
      this.logger.error("Error sending failure payload", {
        accountId: account.account_id,
        failureWebhook,
        error: serializeError(error),
      });
    }
  }
}

// -----------------------------
// Reconnect limiter
// -----------------------------

class Semaphore {
  constructor(limit) {
    this.limit = limit;
    this.active = 0;
    this.waiters = [];
  }

  async acquire() {
    if (this.active < this.limit) {
      this.active += 1;
      return;
    }
    await new Promise((resolve) => this.waiters.push(resolve));
    this.active += 1;
  }

  release() {
    this.active = Math.max(0, this.active - 1);
    const waiter = this.waiters.shift();
    if (waiter) waiter();
  }
}

// -----------------------------
// Account worker
// -----------------------------

class AccountWorker {
  constructor({
    account,
    config,
    logger,
    parseQueue,
    deliveryQueue,
    dedupeStore,
    failureRouter,
    webhookClient,
    reconnectSemaphore,
    metrics,
  }) {
    this.account = account;
    this.config = config;
    this.logger = logger;
    this.parseQueue = parseQueue;
    this.deliveryQueue = deliveryQueue;
    this.dedupeStore = dedupeStore;
    this.failureRouter = failureRouter;
    this.webhookClient = webhookClient;
    this.reconnectSemaphore = reconnectSemaphore;
    this.metrics = metrics;

    this.client = null;
    this.running = false;
    this.stopped = false;
    this.reconnectAttempt = 0;
    this.state = "INIT";
    this.uidvalidity = null;
    this.lastKnownUidNext = null;
    this.lastSuccessfulConnectAt = null;
    this.lastMailboxEventAt = null;
    this.lastDeliverySuccessAt = null;
    this.consecutiveConnectFailures = 0;
    this.consecutiveDeliveryFailures = 0;
    this.loopPromise = null;
  }

  getStatus() {
    return {
      account_id: this.account.account_id,
      email: this.account.email,
      host: this.account.host,
      state: this.state,
      running: this.running,
      stopped: this.stopped,
      reconnectAttempt: this.reconnectAttempt,
      lastSuccessfulConnectAt: this.lastSuccessfulConnectAt,
      lastMailboxEventAt: this.lastMailboxEventAt,
      lastDeliverySuccessAt: this.lastDeliverySuccessAt,
      consecutiveConnectFailures: this.consecutiveConnectFailures,
      consecutiveDeliveryFailures: this.consecutiveDeliveryFailures,
      mailbox: this.account.mailbox,
    };
  }

  start() {
    if (this.loopPromise) return;
    this.running = true;
    this.stopped = false;
    this.loopPromise = this.#runLoop();
  }

  async stop() {
    this.running = false;
    this.stopped = true;
    this.state = "STOPPED";

    try {
      if (this.client) {
        await this.client.logout().catch(() => {});
      }
    } catch (_) {
      // ignore on shutdown
    }
  }

  async #runLoop() {
    while (this.running) {
      try {
        await this.reconnectSemaphore.acquire();
        try {
          await this.#connectAndListen();
          this.reconnectAttempt = 0;
          this.consecutiveConnectFailures = 0;
        } finally {
          this.reconnectSemaphore.release();
        }
      } catch (error) {
        this.consecutiveConnectFailures += 1;
        this.reconnectAttempt += 1;
        this.state = "RECONNECT_WAIT";

        const delayMs = jitteredDelay(
          this.config.WEBHOOK_RETRY_BASE_MS,
          this.reconnectAttempt,
          120000,
        );
        this.logger.error("IMAP worker loop failed, will reconnect", {
          accountId: this.account.account_id,
          email: this.account.email,
          reconnectAttempt: this.reconnectAttempt,
          delayMs,
          error: serializeError(error),
        });

        await sleep(delayMs);
      }
    }
  }

  async #connectAndListen() {
    this.state = "CONNECTING";

    this.client = new ImapFlow({
      host: this.account.host,
      port: this.account.port,
      secure: this.account.secure,
      auth: {
        user: this.account.email,
        pass: this.account.password,
      },
      tls: { rejectUnauthorized: false },
      logger: false,
    });

    this.client.on("error", (error) => {
      this.logger.error("IMAP client error", {
        accountId: this.account.account_id,
        email: this.account.email,
        error: serializeError(error),
      });
    });

    await this.client.connect();

    const mailboxLock = await this.client.getMailboxLock(this.account.mailbox, {
      readOnly: true,
    });
    try {
      this.uidvalidity = this.client.mailbox.uidValidity;
      this.state = "READY";
      this.lastSuccessfulConnectAt = nowIso();
      this.metrics.connectedWorkers += 1;

      this.logger.info("IMAP worker connected", {
        accountId: this.account.account_id,
        email: this.account.email,
        host: this.account.host,
        port: this.account.port,
        secure: this.account.secure,
        passwordMasked: maskSecret(this.account.password),
        mailbox: this.account.mailbox,
      });

      const existing = await this.client.status(this.account.mailbox, {
        messages: true,
        uidNext: true,
        unseen: true,
      });
      this.logger.debug("Initial mailbox status", {
        accountId: this.account.account_id,
        status: existing,
      });

      // Catch up on messages that arrived while disconnected
      // Use enqueueMessages directly — we already hold the mailbox lock
      if (this.lastKnownUidNext && existing.uidNext > this.lastKnownUidNext) {
        this.logger.info("Catching up on missed messages", {
          accountId: this.account.account_id,
          from: this.lastKnownUidNext,
          to: existing.uidNext - 1,
        });
        await this.#enqueueMessages(`${this.lastKnownUidNext}:*`, true);
      }
      this.lastKnownUidNext = existing.uidNext;

      this.client.on("exists", async (info) => {
        try {
          this.lastMailboxEventAt = nowIso();
          this.logger.info("New mail event received", {
            accountId: this.account.account_id,
            email: this.account.email,
            exists: info,
          });
          await this.#handleExistsEvent(info);
        } catch (error) {
          this.logger.error("Error handling exists event", {
            accountId: this.account.account_id,
            error: serializeError(error),
          });
        }
      });

      while (this.running) {
        await this.client.idle();
      }
    } finally {
      this.metrics.connectedWorkers = Math.max(
        0,
        this.metrics.connectedWorkers - 1,
      );
      mailboxLock.release();
      try {
        await this.client.logout().catch(() => {});
      } catch (_) {
        // ignore
      }
      this.client = null;
    }
  }

  async #handleExistsEvent() {
    if (!this.client) return;
    const uidRangeEnd = this.client.mailbox?.exists || 0;
    if (!uidRangeEnd) return;
    // Mailbox already selected (we're inside the IDLE event), no lock needed
    await this.#enqueueMessages(`${Math.max(1, uidRangeEnd - 10)}:*`, false);
  }

  // Lightweight discovery — no source download so the IDLE connection is never stressed.
  // useUid=true for UID ranges (catch-up), false for sequence ranges (exists event).
  async #enqueueMessages(range, useUid) {
    if (!this.client) return;
    for await (const message of this.client.fetch(
      range,
      { uid: true, envelope: true, internalDate: true, size: true, flags: true },
      { uid: useUid },
    )) {
      const uid = message.uid;
      const uidvalidity = this.uidvalidity || this.client.mailbox.uidValidity;
      const dedupeKey = `${this.account.account_id}:${uidvalidity}:${uid}`;
      if (this.dedupeStore.has(dedupeKey)) continue;

      const meta = {
        uid,
        uidvalidity,
        envelope: message.envelope,
        internalDate: message.internalDate,
        size: message.size,
        flags: Array.isArray(message.flags) ? message.flags : [],
      };

      this.logger.info("Queuing message for processing", {
        accountId: this.account.account_id,
        uid,
        dedupeKey,
      });

      await this.parseQueue.push(
        async () => { await this.#processMessage(meta); },
        { accountId: this.account.account_id, uid },
      );
    }
  }

  // Opens a dedicated short-lived IMAP connection to download the raw source.
  // Keeps the IDLE connection untouched — Hostinger drops BODY[] on the IDLE connection.
  async #fetchSource(uid) {
    const fetchClient = new ImapFlow({
      host: this.account.host,
      port: this.account.port,
      secure: this.account.secure,
      auth: { user: this.account.email, pass: this.account.password },
      tls: { rejectUnauthorized: false },
      logger: false,
    });
    await fetchClient.connect();
    let rawSource;
    const lock = await fetchClient.getMailboxLock(this.account.mailbox, { readOnly: true });
    try {
      for await (const msg of fetchClient.fetch(String(uid), { source: true }, { uid: true })) {
        rawSource = msg.source;
      }
    } finally {
      lock.release();
      await fetchClient.logout().catch(() => {});
    }
    return rawSource;
  }

  async #processMessage(source) {
    const dedupeKey = `${this.account.account_id}:${source.uidvalidity}:${source.uid}`;
    if (this.dedupeStore.has(dedupeKey)) {
      return;
    }

    const maxBytes = this.config.MAX_MESSAGE_SIZE_MB * 1024 * 1024;
    if (source.size && source.size > maxBytes) {
      throw new Error(
        `Message exceeds MAX_MESSAGE_SIZE_MB (${source.size} bytes > ${maxBytes})`,
      );
    }

    const rawSource = source.source ?? await this.#fetchSource(source.uid);
    if (!rawSource) {
      throw new Error(`Failed to fetch raw source for UID ${source.uid}`);
    }

    const parsed = await simpleParser(rawSource, {
      skipImageLinks: true,
      skipHtmlToText: false,
      maxHtmlLengthToParse: maxBytes,
    });

    const payload = await buildPayload({
      account: this.account,
      source,
      parsed,
    });

    await this.deliveryQueue.push(
      async () => {
        const endpoints = this.account.webhook_to_send_data;
        const results = await Promise.all(
          endpoints.map((url) =>
            this.webhookClient.deliverWithRetry({
              url,
              payload,
              idempotencyKey: `${dedupeKey}:${url}`,
              accountId: this.account.account_id,
            }),
          ),
        );

        let anyFailure = false;
        for (let i = 0; i < endpoints.length; i++) {
          const url = endpoints[i];
          const result = results[i];
          if (result.success) {
            this.metrics.deliveredCount += 1;
            this.logger.info("Webhook delivered successfully", {
              accountId: this.account.account_id,
              dedupeKey,
              url,
              attempts: result.attempts,
            });
          } else {
            anyFailure = true;
            this.metrics.deliveryFailureCount += 1;
            this.logger.error("Webhook delivery failed after retries", {
              accountId: this.account.account_id,
              dedupeKey,
              url,
              result,
            });
            await this.failureRouter.handleFailure({
              account: this.account,
              dedupeKey,
              originalPayload: payload,
              deliveryResult: result,
              targetWebhook: url,
            });
          }
        }

        this.dedupeStore.markProcessed({
          dedupeKey,
          accountId: this.account.account_id,
          uid: source.uid,
          uidvalidity: source.uidvalidity,
        });
        if (!anyFailure) {
          this.lastDeliverySuccessAt = nowIso();
          this.consecutiveDeliveryFailures = 0;
        } else {
          this.consecutiveDeliveryFailures += 1;
        }
      },
      {
        accountId: this.account.account_id,
        uid: source.uid,
        dedupeKey,
      },
    );
  }
}

// -----------------------------
// Connection manager
// -----------------------------

class ConnectionManager {
  constructor({
    config,
    logger,
    parseQueue,
    deliveryQueue,
    dedupeStore,
    failureRouter,
    webhookClient,
    metrics,
  }) {
    this.config = config;
    this.logger = logger;
    this.parseQueue = parseQueue;
    this.deliveryQueue = deliveryQueue;
    this.dedupeStore = dedupeStore;
    this.failureRouter = failureRouter;
    this.webhookClient = webhookClient;
    this.metrics = metrics;
    this.workers = new Map();
    this.reconnectSemaphore = new Semaphore(
      this.config.MAX_CONCURRENT_RECONNECTS,
    );
  }

  getStatuses() {
    return Array.from(this.workers.values()).map((worker) =>
      worker.getStatus(),
    );
  }

  async applyAccounts(accounts) {
    const selected = selectAccounts(accounts, this.config);
    const selectedMap = new Map(selected.map((acc) => [acc.account_id, acc]));

    for (const [accountId, worker] of this.workers.entries()) {
      const next = selectedMap.get(accountId);
      if (!next || JSON.stringify(worker.account) !== JSON.stringify(next)) {
        this.logger.info("Stopping worker due to account removal or change", {
          accountId,
        });
        await worker.stop();
        this.workers.delete(accountId);
      }
    }

    const toStart = [];
    for (const account of selected) {
      if (!this.workers.has(account.account_id)) {
        const worker = new AccountWorker({
          account,
          config: this.config,
          logger: this.logger,
          parseQueue: this.parseQueue,
          deliveryQueue: this.deliveryQueue,
          dedupeStore: this.dedupeStore,
          failureRouter: this.failureRouter,
          webhookClient: this.webhookClient,
          reconnectSemaphore: this.reconnectSemaphore,
          metrics: this.metrics,
        });
        this.workers.set(account.account_id, worker);
        toStart.push(worker);
      }
    }

    for (
      let i = 0;
      i < toStart.length;
      i += this.config.ACCOUNT_CONNECT_BATCH_SIZE
    ) {
      const batch = toStart.slice(
        i,
        i + this.config.ACCOUNT_CONNECT_BATCH_SIZE,
      );
      batch.forEach((worker) => worker.start());
      this.logger.info("Started connection batch", {
        batchSize: batch.length,
        batchIndex: i / this.config.ACCOUNT_CONNECT_BATCH_SIZE,
      });
      if (i + this.config.ACCOUNT_CONNECT_BATCH_SIZE < toStart.length) {
        await sleep(1000);
      }
    }

    this.metrics.activeWorkers = this.workers.size;
  }

  async stopAll() {
    const workers = Array.from(this.workers.values());
    for (const worker of workers) {
      await worker.stop();
    }
    this.workers.clear();
    this.metrics.activeWorkers = 0;
  }
}

// -----------------------------
// Runtime metrics
// -----------------------------

function createMetrics() {
  return {
    startedAt: nowIso(),
    activeWorkers: 0,
    connectedWorkers: 0,
    deliveredCount: 0,
    deliveryFailureCount: 0,
    dbReloadCount: 0,
  };
}

// -----------------------------
// App bootstrap
// -----------------------------

async function main() {
  const config = loadConfig();
  const logger = createLogger(config.LOG_LEVEL);
  const metrics = createMetrics();

  logger.info("Starting application", {
    APP_PORT: config.APP_PORT,
    LOG_LEVEL: config.LOG_LEVEL,
    USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS:
      config.USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS,
    CONNECT_ALL_IAMP_ACCOUNTS: config.CONNECT_ALL_IAMP_ACCOUNTS,
    IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP:
      config.IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP,
  });

  const db = initDb(config.SQLITE_DB_PATH);
  const dedupeStore = new DedupeStore(db);
  const failureStore = new FailureStore(db);
  const parseQueue = new AsyncQueue({
    name: "parseQueue",
    concurrency: config.MAX_PARSE_CONCURRENCY,
    maxSize: config.INTERNAL_QUEUE_MAX_SIZE,
    logger,
  });
  const deliveryQueue = new AsyncQueue({
    name: "deliveryQueue",
    concurrency: config.MAX_DELIVERY_CONCURRENCY,
    maxSize: config.INTERNAL_QUEUE_MAX_SIZE,
    logger,
  });
  const webhookClient = new WebhookClient(config, logger);
  const failureRouter = new FailureRouter({
    config,
    webhookClient,
    failureStore,
    logger,
  });

  const accountSource = config.USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS
    ? new SqliteAccountSource(db)
    : new EnvAccountSource(config);

  const connectionManager = new ConnectionManager({
    config,
    logger,
    parseQueue,
    deliveryQueue,
    dedupeStore,
    failureRouter,
    webhookClient,
    metrics,
  });

  async function reloadAccounts(reason = "manual") {
    const allAccounts = accountSource.loadAccounts();
    ensureUniqueAccounts(allAccounts);
    const selected = selectAccounts(allAccounts, config);
    logger.info("Reloading accounts", {
      reason,
      source: config.USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS
        ? "sqlite"
        : "env",
      totalAccounts: allAccounts.length,
      selectedAccounts: selected.length,
    });
    await connectionManager.applyAccounts(allAccounts);
    metrics.dbReloadCount += 1;
  }

  await reloadAccounts("startup");

  let dbPollTimer = null;
  if (config.USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS) {
    dbPollTimer = setInterval(() => {
      reloadAccounts("db_poll").catch((error) => {
        logger.error("DB poll reload failed", { error: serializeError(error) });
      });
    }, config.DB_POLL_INTERVAL_MS);
  }

  const app = express();
  app.use(express.json({ limit: "5mb" }));

  function authGuard(req, res, next) {
    if (!config.HEALTH_AUTH_TOKEN) return next();
    const token = req.header("x-auth-token");
    if (token !== config.HEALTH_AUTH_TOKEN) {
      return res.status(401).json({ ok: false, error: "Unauthorized" });
    }
    return next();
  }

  app.get("/health", authGuard, (req, res) => {
    res.json({
      ok: true,
      startedAt: metrics.startedAt,
      uptimeSeconds: Math.floor(process.uptime()),
      activeWorkers: metrics.activeWorkers,
      connectedWorkers: metrics.connectedWorkers,
      parseQueue: {
        size: parseQueue.size,
        active: parseQueue.active,
        processedCount: parseQueue.processedCount,
        failedCount: parseQueue.failedCount,
      },
      deliveryQueue: {
        size: deliveryQueue.size,
        active: deliveryQueue.active,
        processedCount: deliveryQueue.processedCount,
        failedCount: deliveryQueue.failedCount,
      },
      metrics,
    });
  });

  app.get("/status", authGuard, (req, res) => {
    res.json({
      ok: true,
      source: config.USE_DB_INSTEAD_OF_ENV_FOR_EMAIL_CONNECTIONS
        ? "sqlite"
        : "env",
      connectAll: config.CONNECT_ALL_IAMP_ACCOUNTS,
      limitedConnectionsWhenDisabled:
        config.IF_CONNECT_ALL_DISABLE_NUMBER_OF_CONNECTIONS_FOR_IMAP,
      workers: connectionManager.getStatuses(),
    });
  });

  app.post("/admin/reload", authGuard, async (req, res) => {
    try {
      await reloadAccounts("admin_reload");
      res.json({ ok: true });
    } catch (error) {
      logger.error("Admin reload failed", { error: serializeError(error) });
      res.status(500).json({ ok: false, error: error.message });
    }
  });

  app.get("/admin/failures", authGuard, (req, res) => {
    const limit = Math.min(toInt(req.query.limit, 50, 1, 500), 500);
    const rows = db
      .prepare(
        `
      SELECT * FROM delivery_failures
      ORDER BY id DESC
      LIMIT ?
    `,
      )
      .all(limit);
    res.json({ ok: true, rows });
  });

  app.post("/admin/shutdown", authGuard, (_req, res) => {
    res.json({ ok: true, message: "Shutdown initiated" });
    setImmediate(() => shutdown("HTTP /admin/shutdown"));
  });

  const server = app.listen(config.APP_PORT, () => {
    logger.info("HTTP server started", { port: config.APP_PORT });
  });

  async function shutdown(signal) {
    logger.warn("Shutdown requested", { signal });
    setTimeout(() => { process.exit(1); }, 5000).unref();
    try {
      if (dbPollTimer) clearInterval(dbPollTimer);
      await connectionManager.stopAll();
      parseQueue.close();
      deliveryQueue.close();
      await parseQueue.waitForIdle(15000);
      await deliveryQueue.waitForIdle(15000);
      server.close(() => {
        logger.info("HTTP server closed");
      });
      accountSource.close?.();
      db.close();
      process.exit(0);
    } catch (error) {
      logger.error("Error during shutdown", { error: serializeError(error) });
      process.exit(1);
    }
  }

  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main().catch((error) => {
  console.error(
    JSON.stringify({
      ts: nowIso(),
      level: "error",
      message: "Fatal startup error",
      meta: serializeError(error),
    }),
  );
  process.exit(1);
});
