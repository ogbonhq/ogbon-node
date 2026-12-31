import {
  OgbonAPIError,
  OgbonAuthenticationError,
  OgbonConnectionError,
  OgbonError,
  OgbonInvalidRequestError,
  OgbonNotFoundError,
  OgbonRateLimitError,
  OgbonTimeoutError,
} from "./errors";
import { scrambleLinks } from "./links";
import type {
  CheckParams,
  EventParams,
  FallbackReason,
  OutcomeParams,
  Verdict,
  VerdictParams,
  WebhookEvent,
} from "./types";
import { verifyWebhook, type VerifyOptions } from "./webhooks";

export const VERSION = "1.1.0";
export const DEFAULT_BASE_URL = "https://api.ogbon.com/v1";
export const DEFAULT_TIMEOUT_MS = 2000;
/** The header the browser and mobile SDKs' token travels in. */
export const TOKEN_HEADER = "x-ogbon-token";

export interface OgbonOptions {
  /** Your secret key (`ogb_sec_...`). Defaults to the `OGBON_SECRET_KEY` environment variable. Keep it on your server. */
  secretKey?: string;
  /** Defaults to `OGBON_API_URL`, then https://api.ogbon.com/v1. */
  baseUrl?: string;
  /** How long to wait for Ogbon, in milliseconds. Default 2000, as Ogbon recommends. */
  timeoutMs?: number;
  /** A fetch implementation to use instead of the global one. */
  fetch?: typeof fetch;
}

type Json = Record<string, unknown>;

function env(name: string): string | undefined {
  return typeof process !== "undefined" ? process.env?.[name] : undefined;
}

function clean<T extends Json>(obj: T): T {
  for (const key of Object.keys(obj)) if (obj[key] === undefined || obj[key] === null || obj[key] === "") delete obj[key];
  return obj;
}

export function toVerdict(raw: Json): Verdict {
  const verdict = raw.verdict;
  if (verdict !== "allow" && verdict !== "challenge" && verdict !== "block") {
    throw new OgbonAPIError("Ogbon's answer had no verdict.", "bad_response");
  }
  const out: Verdict = {
    verdict,
    sessionId: raw.session_id as string | undefined,
    deviceId: raw.device_id as string | undefined,
    who: raw.who as Verdict["who"],
    action: raw.action as string | undefined,
    platform: raw.platform as Verdict["platform"],
    trustTier: raw.trust_tier as string | undefined,
    rule: (raw.rule as Verdict["rule"]) ?? null,
    signals: Array.isArray(raw.signals) ? (raw.signals as Verdict["signals"]) : [],
    emailDomain: raw.email_domain,
    challenge: raw.challenge as Verdict["challenge"],
    uvVerified: raw.uv_verified as boolean | undefined,
    provenance: raw.provenance as string | undefined,
    hardwareKeyId: raw.hardware_key_id as string | null | undefined,
    intentReceipt: raw.intent_receipt as string | null | undefined,
    intentChain: raw.intent_chain,
    quotaExceeded: raw.quota_exceeded as boolean | undefined,
    raw,
  };
  for (const key of Object.keys(out) as (keyof Verdict)[]) if (out[key] === undefined) delete out[key];
  return out;
}

/** The safe answer when Ogbon can't be asked: challenge, so a person can still get through. */
export function fallbackVerdict(reason: FallbackReason): Verdict {
  return { verdict: "challenge", signals: [], rule: null, fallback: reason };
}

function reasonFor(error: unknown): FallbackReason {
  if (error instanceof OgbonTimeoutError) return "timeout";
  if (error instanceof OgbonConnectionError) return "network_error";
  if (error instanceof OgbonAuthenticationError) return "invalid_secret_key";
  if (error instanceof OgbonInvalidRequestError) return "invalid_request";
  if (error instanceof OgbonRateLimitError) return "rate_limited";
  if (error instanceof OgbonError && error.code === "bad_response") return "bad_response";
  return "server_error";
}

export class Ogbon {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly secretKey: string;
  private readonly fetchImpl: typeof fetch;

  readonly webhooks = {
    /** Checks a webhook's `Ogbon-Signature` and returns the event. Throws `OgbonSignatureError` if it's not from Ogbon. */
    verify: <T = Json>(body: string | Uint8Array | ArrayBuffer, signature: string | null | undefined, secret: string, options?: VerifyOptions): Promise<WebhookEvent<T>> =>
      verifyWebhook<T>(body, signature, secret, options),
  };

  constructor(options: OgbonOptions = {}) {
    const secretKey = (options.secretKey ?? env("OGBON_SECRET_KEY") ?? "").trim();
    if (!secretKey) {
      throw new OgbonError("Pass your secret key as `secretKey` or set OGBON_SECRET_KEY.", "missing_secret_key");
    }
    if (secretKey.startsWith("ogb_pub_")) {
      throw new OgbonError("That's your public key. The server SDK needs your secret key, which starts with ogb_sec_.", "invalid_secret_key");
    }
    this.secretKey = secretKey;
    this.baseUrl = (options.baseUrl ?? env("OGBON_API_URL") ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const f = options.fetch ?? globalThis.fetch;
    if (typeof f !== "function") throw new OgbonError("No fetch available. Use Node.js 20 or later, or pass `fetch`.", "no_fetch");
    this.fetchImpl = f;
  }

  /**
   * Asks Ogbon for a verdict on a token. Throws an `OgbonError` if Ogbon can't answer: use `check()` for the
   * version that never throws and treats a failure as `challenge`.
   */
  async verdict(params: VerdictParams): Promise<Verdict> {
    const body = clean({
      token: params.token ?? undefined,
      action: params.action,
      email: params.email ?? undefined,
      ip: params.ip ?? undefined,
      path: params.path,
      user_agent: params.userAgent,
      params: params.params,
      card_hash: params.cardHash,
      links: await scrambleLinks(params.links, this.secretKey),
    });
    return toVerdict(await this.request("POST", "/protect/verdicts", body));
  }

  /**
   * Asks Ogbon for a verdict and never throws. If there's no token (and `requireToken` isn't false), or Ogbon
   * doesn't answer within the timeout, the verdict is `challenge` and `fallback` says why.
   */
  async check(params: CheckParams): Promise<Verdict> {
    const { requireToken = true, ...rest } = params;
    if (requireToken && !rest.token) return fallbackVerdict("missing_token");
    try {
      return await this.verdict(rest);
    } catch (error) {
      return fallbackVerdict(reasonFor(error));
    }
  }

  /** Tells Ogbon how a challenge ended, so the session in the dashboard shows it and Ogbon learns from it. */
  async reportOutcome(sessionId: string, params: OutcomeParams): Promise<{ ok: boolean; sessionId: string; outcome: string }> {
    if (!sessionId) throw new OgbonInvalidRequestError("Pass the session_id from the verdict.", "missing_session_id");
    const body = clean({
      status: params.status,
      kind: params.kind,
      outcome: params.outcome,
      attempts: params.attempts,
      elapsed_ms: params.elapsedMs,
    });
    const raw = await this.request("POST", `/protect/sessions/${encodeURIComponent(sessionId)}/outcome`, body);
    return { ok: Boolean(raw.ok), sessionId: String(raw.session_id ?? sessionId), outcome: String(raw.outcome ?? "") };
  }

  /**
   * Tells Ogbon what happened after you allowed a request, such as a wrong password or a declined card. Ogbon uses
   * these to catch credential stuffing, code guessing and card testing.
   */
  async reportEvent(params: EventParams): Promise<{ ok: boolean; event: string }> {
    const body = clean({
      event: params.event,
      session_id: params.sessionId,
      device_id: params.deviceId,
      ip: params.ip,
      email: params.email,
      action: params.action,
      card_hash: params.cardHash,
    });
    const raw = await this.request("POST", "/protect/events", body);
    return { ok: Boolean(raw.ok), event: String(raw.event ?? params.event) };
  }

  private async request(method: string, path: string, body: Json): Promise<Json> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${this.secretKey}`,
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": `ogbon-node/${VERSION}`,
          "X-Ogbon-SDK": `node/${VERSION}`,
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } catch (error) {
      if (controller.signal.aborted) throw new OgbonTimeoutError(`Ogbon didn't answer within ${this.timeoutMs} ms.`, "timeout");
      throw new OgbonConnectionError(`Could not reach Ogbon: ${(error as Error)?.message ?? error}`, "network_error");
    } finally {
      clearTimeout(timer);
    }

    let data: Json | null = null;
    try {
      data = (await res.json()) as Json;
    } catch {
      data = null;
    }
    if (res.ok) {
      if (!data || typeof data !== "object") throw new OgbonAPIError("Ogbon's answer was not JSON.", "bad_response", res.status);
      return data;
    }

    const err = (data?.error ?? {}) as { code?: string; message?: string };
    const code = err.code ?? `http_${res.status}`;
    const message = err.message ?? `Ogbon answered HTTP ${res.status}.`;
    if (res.status === 401 || res.status === 403) throw new OgbonAuthenticationError(message, code, res.status);
    if (res.status === 404) throw new OgbonNotFoundError(message, code, res.status);
    if (res.status === 429) throw new OgbonRateLimitError(message, code, res.status);
    if (res.status >= 400 && res.status < 500) throw new OgbonInvalidRequestError(message, code, res.status);
    throw new OgbonAPIError(message, code, res.status);
  }
}
