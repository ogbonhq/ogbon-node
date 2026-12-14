import { Ogbon as BaseOgbon } from "./client";
import {
  protectMiddleware,
  readFetchRequest,
  type FetchCheckOptions,
  type ProtectOptions,
  type RequestLike,
  type ResponseLike,
} from "./middleware";
import type { Verdict } from "./types";

export class Ogbon extends BaseOgbon {
  /**
   * Express or Connect middleware for one route. It puts the verdict on `req.ogbon` and only calls `next()` when
   * Ogbon allows the request.
   *
   *     app.post("/signup", express.json(), ogbon.protect({ action: "signup" }), createAccount);
   */
  protect<Req extends RequestLike = RequestLike, Res extends ResponseLike = ResponseLike>(options: ProtectOptions<Req, Res>) {
    return protectMiddleware<Req, Res>(this, options);
  }

  /**
   * Checks a Fetch API `Request`, for Next.js route handlers, Hono, Bun, Deno and Cloudflare Workers. Never throws.
   *
   *     const verdict = await ogbon.checkRequest(request, { action: "signup", email });
   *     if (verdict.verdict !== "allow") return Response.json({ error: "..." }, { status: 403 });
   */
  checkRequest(request: Request, options: FetchCheckOptions): Promise<Verdict> {
    const { token, ip, path } = readFetchRequest(request);
    return this.check({
      token,
      action: options.action,
      email: options.email,
      ip: options.ip ?? ip,
      path,
      userAgent: request.headers.get("user-agent") ?? undefined,
      requireToken: options.requireToken,
    });
  }
}

export default Ogbon;
export { DEFAULT_BASE_URL, DEFAULT_TIMEOUT_MS, TOKEN_HEADER, VERSION, fallbackVerdict } from "./client";
export type { OgbonOptions } from "./client";
export * from "./errors";
export * from "./types";
export { tokenFromRequest, readFetchRequest } from "./middleware";
export type { FetchCheckOptions, NextFunction, ProtectOptions, RequestLike, ResponseLike } from "./middleware";
export { computeSignature, parseSignatureHeader, verifyWebhook, SIGNATURE_HEADER } from "./webhooks";
export type { VerifyOptions } from "./webhooks";
