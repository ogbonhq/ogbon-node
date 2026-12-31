import { createHmac } from "node:crypto";
import type { AddressInfo } from "node:net";
import express from "express";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import Ogbon, {
  OgbonAuthenticationError,
  OgbonError,
  OgbonInvalidRequestError,
  OgbonNotFoundError,
  OgbonSignatureError,
  OgbonTimeoutError,
  verifyWebhook,
} from "../src/index";
import { SECRET, startFakeOgbon, type FakeOgbon } from "./fake-ogbon";

let fake: FakeOgbon;
let ogbon: Ogbon;

beforeAll(async () => {
  fake = await startFakeOgbon();
  ogbon = new Ogbon({ secretKey: SECRET, baseUrl: fake.url });
});
afterAll(() => fake.close());
afterEach(() => {
  fake.requests.length = 0;
  fake.delayMs = 0;
  fake.failWith = null;
});

describe("new Ogbon()", () => {
  it("needs a secret key and refuses a public key", () => {
    const saved = process.env.OGBON_SECRET_KEY;
    delete process.env.OGBON_SECRET_KEY;
    expect(() => new Ogbon()).toThrowError(/OGBON_SECRET_KEY/);
    expect(() => new Ogbon({ secretKey: "ogb_pub_live_x" })).toThrowError(/public key/);
    process.env.OGBON_SECRET_KEY = SECRET;
    expect(() => new Ogbon()).not.toThrow();
    if (saved === undefined) delete process.env.OGBON_SECRET_KEY;
    else process.env.OGBON_SECRET_KEY = saved;
  });
});

describe("verdict()", () => {
  it("sends the token, action, email and IP with the secret key, and maps the answer", async () => {
    const v = await ogbon.verdict({ token: "otk_1", action: "signup", email: "ada@example.com", ip: "102.89.23.4", cardHash: "" });
    expect(v).toMatchObject({ verdict: "allow", sessionId: "ses_test_a", deviceId: "dev_test_a", who: "person", action: "signup", platform: "web", trustTier: "wasm-verified", signals: [] });
    expect(v.raw).toMatchObject({ session_id: "ses_test_a" });
    const req = fake.requests[0];
    expect(req.path).toBe("/v1/protect/verdicts");
    expect(req.headers.authorization).toBe(`Bearer ${SECRET}`);
    expect(req.headers["user-agent"]).toMatch(/^ogbon-node\//);
    expect(req.body).toEqual({ token: "otk_1", action: "signup", email: "ada@example.com", ip: "102.89.23.4" });
  });

  it("scrambles links before they leave the server", async () => {
    await ogbon.verdict({ token: "otk_1", links: { phone: "+234 (801) 000-0001", student_number: " ST-113  É ", promo_code: "", company: null } });
    expect(fake.requests[0].body).toEqual({ token: "otk_1", links: { phone: "ab9fbad1473659f0e8dd42c06cd67ce0a32e160a118f26df2d626f57824de9e2", student_number: "dbfc7e51662cb7ec22debbc33179a40ca5213dc9bd9ee3715712b1014fd39bc5" } });
    await ogbon.verdict({ token: "otk_1", links: { phone: undefined } });
    expect(fake.requests[1].body).toEqual({ token: "otk_1" });
  });

  it("returns block and challenge for test emails", async () => {
    await expect(ogbon.verdict({ token: "otk_2", email: "ada+block@example.com" })).resolves.toMatchObject({ verdict: "block", who: "bot" });
    await expect(ogbon.verdict({ token: "otk_3", email: "ada+challenge@example.com" })).resolves.toMatchObject({ verdict: "challenge" });
  });

  it("throws typed errors", async () => {
    const bad = new Ogbon({ secretKey: "ogb_sec_test_wrong", baseUrl: fake.url });
    await expect(bad.verdict({ token: "otk_4" })).rejects.toBeInstanceOf(OgbonAuthenticationError);
    await expect(bad.verdict({ token: "otk_4" })).rejects.toMatchObject({ code: "invalid_secret_key", status: 401 });

    fake.delayMs = 300;
    const slow = new Ogbon({ secretKey: SECRET, baseUrl: fake.url, timeoutMs: 50 });
    await expect(slow.verdict({ token: "otk_5" })).rejects.toBeInstanceOf(OgbonTimeoutError);
  });
});

describe("check()", () => {
  it("gives challenge without calling Ogbon when the token is missing", async () => {
    await expect(ogbon.check({ action: "login" })).resolves.toMatchObject({ verdict: "challenge", fallback: "missing_token" });
    expect(fake.requests).toHaveLength(0);
  });

  it("calls Ogbon without a token when requireToken is false", async () => {
    await expect(ogbon.check({ action: "api", requireToken: false, ip: "1.2.3.4" })).resolves.toMatchObject({ verdict: "allow" });
    expect(fake.requests[0].body).toEqual({ action: "api", ip: "1.2.3.4" });
  });

  it("gives challenge when Ogbon is slow, down or the key is wrong", async () => {
    fake.delayMs = 300;
    const slow = new Ogbon({ secretKey: SECRET, baseUrl: fake.url, timeoutMs: 50 });
    await expect(slow.check({ token: "otk_6" })).resolves.toMatchObject({ verdict: "challenge", fallback: "timeout" });
    fake.delayMs = 0;

    fake.failWith = 503;
    await expect(ogbon.check({ token: "otk_7" })).resolves.toMatchObject({ verdict: "challenge", fallback: "server_error" });
    fake.failWith = null;

    const bad = new Ogbon({ secretKey: "ogb_sec_test_wrong", baseUrl: fake.url });
    await expect(bad.check({ token: "otk_8" })).resolves.toMatchObject({ verdict: "challenge", fallback: "invalid_secret_key" });

    const offline = new Ogbon({ secretKey: SECRET, baseUrl: "http://127.0.0.1:1/v1" });
    await expect(offline.check({ token: "otk_9" })).resolves.toMatchObject({ verdict: "challenge", fallback: "network_error" });
  });

  it("gives bad_response when the answer has no verdict", async () => {
    const weird = new Ogbon({ secretKey: SECRET, fetch: async () => new Response(JSON.stringify({ hello: 1 }), { status: 200 }) });
    await expect(weird.check({ token: "otk_10" })).resolves.toMatchObject({ verdict: "challenge", fallback: "bad_response" });
  });
});

describe("reportOutcome() and reportEvent()", () => {
  it("sends the outcome in snake_case", async () => {
    const res = await ogbon.reportOutcome("ses_test_c", { status: "passed", kind: "email_otp", attempts: 2, elapsedMs: 8400 });
    expect(res).toEqual({ ok: true, sessionId: "ses_test_c", outcome: "Passed with an email code" });
    expect(fake.requests[0].path).toBe("/v1/protect/sessions/ses_test_c/outcome");
    expect(fake.requests[0].body).toEqual({ status: "passed", kind: "email_otp", attempts: 2, elapsed_ms: 8400 });
  });

  it("throws for an unknown session or a bad status", async () => {
    await expect(ogbon.reportOutcome("ses_missing", { status: "failed" })).rejects.toBeInstanceOf(OgbonNotFoundError);
    await expect(ogbon.reportOutcome("ses_1", { status: "maybe" as never })).rejects.toBeInstanceOf(OgbonInvalidRequestError);
    await expect(ogbon.reportOutcome("", { status: "passed" })).rejects.toBeInstanceOf(OgbonError);
  });

  it("reports events", async () => {
    await expect(ogbon.reportEvent({ event: "login_failed", sessionId: "ses_1", email: "ada@example.com" })).resolves.toEqual({ ok: true, event: "login_failed" });
    expect(fake.requests[0].body).toEqual({ event: "login_failed", session_id: "ses_1", email: "ada@example.com" });
    await expect(ogbon.reportEvent({ event: "nope" as never })).rejects.toBeInstanceOf(OgbonInvalidRequestError);
  });
});

describe("protect() middleware", () => {
  async function serve(app: express.Express) {
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    const { port } = server.address() as AddressInfo;
    return { url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => server.close(r)) };
  }

  function makeApp(options: Partial<Parameters<Ogbon["protect"]>[0]> = {}) {
    const app = express();
    app.use(express.json());
    app.post("/signup", ogbon.protect({ action: "signup", ...options }), (req, res) => {
      res.json({ created: true, verdict: (req as any).ogbon.verdict });
    });
    return app;
  }

  const post = (url: string, body: unknown, token?: string) =>
    fetch(`${url}/signup`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token ? { "x-ogbon-token": token } : {}) },
      body: JSON.stringify(body),
    });

  it("lets allowed requests through and puts the verdict on req.ogbon", async () => {
    const s = await serve(makeApp());
    const res = await post(s.url, { email: "ada@example.com" }, "otk_m1");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ created: true, verdict: "allow" });
    expect(fake.requests[0].body).toMatchObject({ token: "otk_m1", action: "signup", email: "ada@example.com" });
    expect(fake.requests[0].body.ip).toBeTruthy();
    await s.close();
  });

  it("answers 403 to block, challenge and a missing token, without saying why", async () => {
    const s = await serve(makeApp());
    for (const [body, token] of [
      [{ email: "ada+block@example.com" }, "otk_m2"],
      [{ email: "ada+challenge@example.com" }, "otk_m3"],
      [{ email: "ada@example.com" }, undefined],
    ] as const) {
      const res = await post(s.url, body, token);
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: { code: "request_rejected", message: "Request could not be completed" } });
    }
    await s.close();
  });

  it("lets challenge through with onChallenge: next, and reads the ogbonToken form field", async () => {
    const s = await serve(makeApp({ onChallenge: "next" }));
    const res = await post(s.url, { email: "ada+challenge@example.com", ogbonToken: "otk_m4" });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ created: true, verdict: "challenge" });
    await s.close();
  });

  it("uses onReject and onVerdict", async () => {
    const seen: string[] = [];
    const s = await serve(
      makeApp({
        onVerdict: (v) => seen.push(v.verdict),
        onReject: (_req, res, v) => (res as any).status(429).json({ nope: v.verdict }),
      }),
    );
    const res = await post(s.url, { email: "x+block@example.com" }, "otk_m5");
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ nope: "block" });
    expect(seen).toEqual(["block"]);
    await s.close();
  });
});

describe("checkRequest()", () => {
  it("reads the token, IP and path from a Fetch API Request", async () => {
    const request = new Request("https://shop.example/api/checkout", {
      method: "POST",
      headers: { "x-ogbon-token": "otk_f1", "x-forwarded-for": "102.89.23.4, 10.0.0.1", "user-agent": "Mozilla/5.0" },
    });
    await expect(ogbon.checkRequest(request, { action: "payment" })).resolves.toMatchObject({ verdict: "allow" });
    expect(fake.requests[0].body).toEqual({ token: "otk_f1", action: "payment", ip: "102.89.23.4", path: "/api/checkout", user_agent: "Mozilla/5.0" });
  });
});

describe("webhooks", () => {
  const secret = "whsec_testsecret";
  const body = JSON.stringify({ id: "evt_1", type: "session.blocked", created_at: "2026-12-14T10:00:00Z", data: { session_id: "ses_1" } });
  const sign = (t: number, b = body) => `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${b}`).digest("hex")}`;

  it("accepts a signature made the way Ogbon makes it", async () => {
    const t = Math.floor(Date.now() / 1000);
    const event = await ogbon.webhooks.verify(body, sign(t), secret);
    expect(event).toMatchObject({ id: "evt_1", type: "session.blocked", data: { session_id: "ses_1" } });
    await expect(verifyWebhook(Buffer.from(body), sign(t), secret)).resolves.toMatchObject({ id: "evt_1" });
  });

  it("refuses a changed body, a wrong secret, an old timestamp and a bad header", async () => {
    const t = Math.floor(Date.now() / 1000);
    await expect(verifyWebhook(body + " ", sign(t), secret)).rejects.toMatchObject({ code: "invalid_signature" });
    await expect(verifyWebhook(body, sign(t), "whsec_other")).rejects.toBeInstanceOf(OgbonSignatureError);
    await expect(verifyWebhook(body, sign(t - 301), secret)).rejects.toMatchObject({ code: "timestamp_out_of_range" });
    await expect(verifyWebhook(body, sign(t - 301), secret, { toleranceSeconds: 0 })).resolves.toBeTruthy();
    await expect(verifyWebhook(body, "garbage", secret)).rejects.toMatchObject({ code: "malformed_signature" });
    await expect(verifyWebhook(body, undefined, secret)).rejects.toMatchObject({ code: "missing_signature" });
  });
});
