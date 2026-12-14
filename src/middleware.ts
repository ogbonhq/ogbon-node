import { TOKEN_HEADER, type Ogbon } from "./client";
import type { Action, Verdict } from "./types";

/** The parts of a Node.js or Express request the middleware reads. */
export interface RequestLike {
  headers: Record<string, string | string[] | undefined>;
  ip?: string;
  body?: unknown;
  path?: string;
  originalUrl?: string;
  url?: string;
  socket?: { remoteAddress?: string };
  ogbon?: Verdict;
}

/** The parts of a Node.js or Express response the middleware uses. */
export interface ResponseLike {
  status?: (code: number) => ResponseLike;
  json?: (body: unknown) => unknown;
  statusCode?: number;
  setHeader?: (name: string, value: string) => unknown;
  end?: (body?: string) => unknown;
  headersSent?: boolean;
}

export type NextFunction = (error?: unknown) => void;

export interface ProtectOptions<Req extends RequestLike = RequestLike, Res extends ResponseLike = ResponseLike> {
  /** The action this route protects, such as `signup`. */
  action: Action;
  /** Reads the email from the request. Defaults to `req.body.email`. */
  email?: (req: Req) => string | null | undefined;
  /** Reads the end user's IP. Defaults to `req.ip` (set `trust proxy` in Express behind a load balancer). */
  ip?: (req: Req) => string | null | undefined;
  /** Gives `challenge` without calling Ogbon when the request has no token. Default true. */
  requireToken?: boolean;
  /**
   * What to do with `challenge`. `"reject"` (the default) answers like `block`. `"next"` lets the route run, with
   * the verdict on `req.ogbon`, so you can ask for a one-time code yourself.
   */
  onChallenge?: "reject" | "next" | ((req: Req, res: Res, next: NextFunction, verdict: Verdict) => unknown);
  /** Answers a blocked (or rejected) request yourself. Defaults to HTTP 403 with a message that doesn't say why. */
  onReject?: (req: Req, res: Res, verdict: Verdict) => unknown;
  /** Called with every verdict, for logging. Don't log email addresses. */
  onVerdict?: (verdict: Verdict, req: Req) => void;
  /** Default 403. */
  rejectStatus?: number;
  /** Default "Request could not be completed". */
  rejectMessage?: string;
}

function header(req: RequestLike, name: string): string | undefined {
  const value = req.headers[name] ?? req.headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

function bodyField(req: RequestLike, name: string): string | undefined {
  const body = req.body as Record<string, unknown> | undefined;
  const value = body && typeof body === "object" ? body[name] : undefined;
  return typeof value === "string" ? value : undefined;
}

/** The token from the `X-Ogbon-Token` header, or the `ogbonToken` form field the auto-attached forms use. */
export function tokenFromRequest(req: RequestLike): string | undefined {
  return header(req, TOKEN_HEADER) || bodyField(req, "ogbonToken") || undefined;
}

function sendReject(res: ResponseLike, status: number, message: string): void {
  if (res.headersSent) return;
  const body = { error: { code: "request_rejected", message } };
  if (typeof res.status === "function" && typeof res.json === "function") {
    res.status(status).json?.(body);
    return;
  }
  res.statusCode = status;
  res.setHeader?.("content-type", "application/json");
  res.end?.(JSON.stringify(body));
}

/** Builds Express or Connect middleware that only lets a request through when Ogbon allows it. */
export function protectMiddleware<Req extends RequestLike = RequestLike, Res extends ResponseLike = ResponseLike>(
  ogbon: Ogbon,
  options: ProtectOptions<Req, Res>,
) {
  const status = options.rejectStatus ?? 403;
  const message = options.rejectMessage ?? "Request could not be completed";
  const reject = (req: Req, res: Res, verdict: Verdict) =>
    options.onReject ? options.onReject(req, res, verdict) : sendReject(res, status, message);

  return async function ogbonProtect(req: Req, res: Res, next: NextFunction): Promise<void> {
    let verdict: Verdict;
    try {
      verdict = await ogbon.check({
        token: tokenFromRequest(req),
        action: options.action,
        email: options.email ? options.email(req) : bodyField(req, "email"),
        ip: options.ip ? options.ip(req) : req.ip ?? req.socket?.remoteAddress,
        path: req.path ?? req.originalUrl ?? req.url,
        requireToken: options.requireToken,
      });
    } catch (error) {
      next(error);
      return;
    }
    req.ogbon = verdict;
    try {
      options.onVerdict?.(verdict, req);
    } catch {
      // Logging must never break the request.
    }

    if (verdict.verdict === "allow") return next();
    if (verdict.verdict === "challenge") {
      const handle = options.onChallenge ?? "reject";
      if (handle === "next") return next();
      if (typeof handle === "function") {
        await handle(req, res, next, verdict);
        return;
      }
    }
    await reject(req, res, verdict);
  };
}

export interface FetchCheckOptions {
  action: Action;
  email?: string | null;
  /**
   * The end user's IP. If you leave it out, it's read from `cf-connecting-ip`, `x-real-ip` or the first
   * `x-forwarded-for` address. Only rely on those headers behind a proxy that sets them.
   */
  ip?: string | null;
  requireToken?: boolean;
}

/** Reads the token and IP from a Fetch API `Request` (Next.js route handlers, Hono, Bun, Deno, Workers). */
export function readFetchRequest(request: Request): { token?: string; ip?: string; path?: string } {
  const h = request.headers;
  const forwarded = h.get("x-forwarded-for")?.split(",")[0]?.trim();
  let path: string | undefined;
  try {
    path = new URL(request.url).pathname;
  } catch {
    path = undefined;
  }
  return {
    token: h.get(TOKEN_HEADER) ?? undefined,
    ip: h.get("cf-connecting-ip") ?? h.get("x-real-ip") ?? forwarded ?? undefined,
    path,
  };
}
