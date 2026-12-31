export type VerdictValue = "allow" | "challenge" | "block";
export type Who = "person" | "bot" | "ai_agent" | "verified_agent";
export type Action =
  | "signup"
  | "login"
  | "payment"
  | "otp"
  | "promo"
  | "loan"
  | "forgot_password"
  | "reset_password"
  | "api"
  | "request"
  | (string & {});

export interface Signal {
  key: string;
  level: "high" | "medium" | "low" | "good" | (string & {});
}

export interface MatchedRule {
  id: string;
  name: string;
}

/** Why `check()` decided `challenge` without an answer from Ogbon. */
export type FallbackReason =
  | "missing_token"
  | "timeout"
  | "network_error"
  | "server_error"
  | "invalid_secret_key"
  | "invalid_request"
  | "rate_limited"
  | "bad_response";

export interface Verdict {
  /** `allow`: go ahead. `challenge`: ask for a one-time code or passkey first. `block`: stop. */
  verdict: VerdictValue;
  sessionId?: string;
  deviceId?: string;
  who?: Who;
  /** The action Ogbon recorded, which it works out from the path when you don't send one. */
  action?: string;
  platform?: "web" | "android" | "ios" | "api" | (string & {});
  trustTier?: string;
  rule?: MatchedRule | null;
  signals: Signal[];
  emailDomain?: unknown;
  /** Present when the rule that matched asks for a particular challenge. */
  challenge?: { kind: string; prompt: string };
  /** True when the person confirmed this action with a passkey or device biometric (see `proveIntent`). */
  uvVerified?: boolean;
  provenance?: string;
  hardwareKeyId?: string | null;
  intentReceipt?: string | null;
  intentChain?: unknown;
  /** True when your plan's monthly sessions are used up. Ogbon then allows everything without checking it. */
  quotaExceeded?: boolean;
  /** Set by `check()` when Ogbon didn't answer and the verdict is the safe default, `challenge`. */
  fallback?: FallbackReason;
  /** The answer as Ogbon sent it, in snake_case. */
  raw?: Record<string, unknown>;
}

export interface VerdictParams {
  /** The token from the browser or app, sent in the `X-Ogbon-Token` header. */
  token?: string | null;
  /** The action being protected. Leave it out and Ogbon uses the token's action or works it out from `path`. */
  action?: Action;
  /** The email address on the request. Ogbon checks its domain for throwaway and new domains. */
  email?: string | null;
  /** The end user's IP address, not your server's. */
  ip?: string | null;
  /** The request path, such as `/api/signup`. Helps Ogbon name the action. */
  path?: string;
  /** The end user's user agent. Only needed when there is no token. */
  userAgent?: string;
  /** The details being approved, such as `{ amount, to }`. Ogbon checks them against the passkey proof. */
  params?: unknown;
  /** A fingerprint that is unique to one card, such as your payment provider's. Never the card number. */
  cardHash?: string;
  /**
   * What says who this request is about, such as `{ phone: "+234 801 000 0001" }` or `{ student_number: "ST-113" }`. Up to
   * five, with names you choose. Ogbon uses them to link the devices behind one attack. The SDK scrambles each value
   * with your secret key before sending it, so Ogbon can match values but never sees them.
   */
  links?: Record<string, string | number | null | undefined>;
}

export interface CheckParams extends VerdictParams {
  /** When true (the default), a missing token gives `challenge` without calling Ogbon. */
  requireToken?: boolean;
}

export type OutcomeStatus = "passed" | "failed" | "abandoned";
export type ChallengeKind = "email_otp" | "sms_otp" | "passkey" | "pow" | (string & {});

export interface OutcomeParams {
  status: OutcomeStatus;
  kind?: ChallengeKind;
  /** A sentence for the dashboard. Ogbon writes one from `status` and `kind` if you leave it out. */
  outcome?: string;
  attempts?: number;
  elapsedMs?: number;
}

export type EventName = "login_failed" | "code_wrong" | "card_tried" | "card_declined" | "signup_completed";

export interface EventParams {
  event: EventName;
  sessionId?: string;
  deviceId?: string;
  ip?: string;
  email?: string;
  action?: Action;
  cardHash?: string;
}

export type WebhookEventType =
  | "session.blocked"
  | "session.challenged"
  | "device.blocked"
  | "attack.started"
  | "rule.changed"
  | "webhook.test"
  | (string & {});

export interface WebhookEvent<T = Record<string, unknown>> {
  id: string;
  type: WebhookEventType;
  created_at: string;
  data: T;
}
