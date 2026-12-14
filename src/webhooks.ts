import { OgbonSignatureError } from "./errors";
import type { WebhookEvent } from "./types";

export const SIGNATURE_HEADER = "Ogbon-Signature";
const DEFAULT_TOLERANCE_SECONDS = 300;
const encoder = new TextEncoder();

function toBytes(body: string | Uint8Array | ArrayBuffer): Uint8Array {
  if (typeof body === "string") return encoder.encode(body);
  return body instanceof Uint8Array ? body : new Uint8Array(body);
}

function hex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Splits `t=1765290000,v1=5f2c...` into its timestamp and signatures. */
export function parseSignatureHeader(header: string): { timestamp: number; signatures: string[] } {
  let timestamp = NaN;
  const signatures: string[] = [];
  for (const part of header.split(",")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key === "t") timestamp = Number(value);
    else if (key === "v1") signatures.push(value.toLowerCase());
  }
  return { timestamp, signatures };
}

/** Computes the `v1` signature Ogbon sends for a body: hex HMAC-SHA256 of `timestamp.body`. */
export async function computeSignature(secret: string, timestamp: number, body: string | Uint8Array | ArrayBuffer): Promise<string> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const prefix = encoder.encode(`${timestamp}.`);
  const bytes = toBytes(body);
  const signed = new Uint8Array(prefix.length + bytes.length);
  signed.set(prefix, 0);
  signed.set(bytes, prefix.length);
  return hex(await crypto.subtle.sign("HMAC", key, signed));
}

export interface VerifyOptions {
  /** How old a webhook may be, in seconds. Default 300. */
  toleranceSeconds?: number;
  /** The time to check against, in Unix seconds. For tests. */
  now?: number;
}

/**
 * Checks a webhook came from Ogbon and returns its event. Pass the raw request body exactly as it arrived (not
 * parsed and re-serialised JSON), the `Ogbon-Signature` header and your endpoint's signing secret (`whsec_...`).
 */
export async function verifyWebhook<T = Record<string, unknown>>(
  body: string | Uint8Array | ArrayBuffer,
  signatureHeader: string | null | undefined,
  secret: string,
  options: VerifyOptions = {},
): Promise<WebhookEvent<T>> {
  if (!secret) throw new OgbonSignatureError("Pass your webhook signing secret.", "missing_secret");
  if (!signatureHeader) throw new OgbonSignatureError(`The ${SIGNATURE_HEADER} header is missing.`, "missing_signature");

  const { timestamp, signatures } = parseSignatureHeader(signatureHeader);
  if (!Number.isFinite(timestamp) || signatures.length === 0) {
    throw new OgbonSignatureError(`The ${SIGNATURE_HEADER} header is not in the form t=...,v1=...`, "malformed_signature");
  }

  const tolerance = options.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (tolerance > 0 && Math.abs(now - timestamp) > tolerance) {
    throw new OgbonSignatureError("The webhook is too old. Check your server's clock.", "timestamp_out_of_range");
  }

  const expected = await computeSignature(secret, timestamp, body);
  if (!signatures.some((sig) => timingSafeEqual(sig, expected))) {
    throw new OgbonSignatureError("The webhook signature doesn't match. Check the signing secret and that the body is raw.", "invalid_signature");
  }

  const text = typeof body === "string" ? body : new TextDecoder().decode(toBytes(body));
  try {
    return JSON.parse(text) as WebhookEvent<T>;
  } catch {
    throw new OgbonSignatureError("The webhook body is not JSON.", "invalid_body");
  }
}
