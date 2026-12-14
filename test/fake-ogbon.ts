import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";

/**
 * A stand-in for api.ogbon.com that answers like the real verdict, outcome and events endpoints, including test-key
 * mode (`+block@` and `+challenge@` emails).
 */
export interface FakeOgbon {
  url: string;
  requests: { method: string; path: string; headers: IncomingMessage["headers"]; body: any }[];
  delayMs: number;
  failWith: number | null;
  close(): Promise<void>;
}

export const SECRET = "ogb_sec_test_abcdefghijklmnopqrstuvwx";

export async function startFakeOgbon(): Promise<FakeOgbon> {
  const used = new Set<string>();
  const fake: FakeOgbon = { url: "", requests: [], delayMs: 0, failWith: null, close: async () => {} };

  const server: Server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    let body: any = {};
    try {
      body = raw ? JSON.parse(raw) : {};
    } catch {
      body = {};
    }
    fake.requests.push({ method: req.method!, path: req.url!, headers: req.headers, body });
    const send = (status: number, payload: unknown) => {
      res.statusCode = status;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(payload));
    };

    if (fake.delayMs) await new Promise((r) => setTimeout(r, fake.delayMs));
    if (fake.failWith) return send(fake.failWith, { error: { code: "internal", message: "Something went wrong." } });
    if (req.headers.authorization !== `Bearer ${SECRET}`) {
      return send(401, { error: { code: "invalid_secret_key", message: "Invalid, revoked, or expired secret key." } });
    }

    if (req.url === "/v1/protect/verdicts") {
      const email = String(body.email ?? "");
      if (body.token) {
        if (used.has(body.token)) return send(200, { verdict: "block", who: "bot", session_id: "ses_replay", signals: [{ key: "automation", level: "high" }], rule: null });
        used.add(body.token);
      }
      if (email.includes("+block@")) {
        return send(200, { verdict: "block", session_id: "ses_test_b", device_id: "dev_test_b", who: "bot", rule: null, signals: [{ key: "throwaway", level: "high" }] });
      }
      if (email.includes("+challenge@")) {
        return send(200, { verdict: "challenge", session_id: "ses_test_c", device_id: "dev_test_c", who: "person", rule: null, signals: [{ key: "new_device", level: "medium" }] });
      }
      return send(200, {
        verdict: "allow",
        session_id: "ses_test_a",
        device_id: "dev_test_a",
        who: "person",
        action: body.action ?? "request",
        platform: "web",
        trust_tier: "wasm-verified",
        rule: null,
        signals: [],
        uv_verified: false,
      });
    }

    const outcome = req.url?.match(/^\/v1\/protect\/sessions\/([^/]+)\/outcome$/);
    if (outcome) {
      if (!["passed", "abandoned", "failed"].includes(body.status)) {
        return send(400, { error: { code: "invalid_status", message: "`status` must be 'passed', 'abandoned', or 'failed'." } });
      }
      if (outcome[1] === "ses_missing") return send(404, { error: { code: "not_found", message: "Session not found." } });
      return send(200, { ok: true, session_id: decodeURIComponent(outcome[1]), outcome: body.outcome ?? `Passed with an email code` });
    }

    if (req.url === "/v1/protect/events") {
      const allowed = ["login_failed", "code_wrong", "card_tried", "card_declined", "signup_completed"];
      if (!allowed.includes(body.event)) return send(400, { error: { code: "invalid_event", message: "Unknown event." } });
      return send(200, { ok: true, event: body.event });
    }

    send(404, { error: { code: "not_found", message: "Not an endpoint." } });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  fake.url = `http://127.0.0.1:${port}/v1`;
  fake.close = () => new Promise((resolve) => server.close(() => resolve()));
  return fake;
}
