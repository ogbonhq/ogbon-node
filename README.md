# @ogbon/node

Ogbon's server SDK for Node.js. It checks the tokens Ogbon's browser and mobile SDKs make, so your server only creates
the account, logs the person in or takes the payment when Ogbon allows it.

- Docs: https://docs.ogbon.com/sdks/node
- Works on Node.js 20 and later, Bun, Deno and edge runtimes. No dependencies.

## Install

```bash
npm install @ogbon/node
```

## Check a request

```ts
import Ogbon from "@ogbon/node";

const ogbon = new Ogbon(); // reads OGBON_SECRET_KEY

const verdict = await ogbon.check({
  token: req.get("X-Ogbon-Token"),
  action: "signup",
  email: req.body.email,
  ip: req.ip, // the end user's IP, not your server's
});

if (verdict.verdict === "block") return res.status(403).json({ error: "Sign up could not be completed" });
if (verdict.verdict === "challenge") return askForOneTimeCode(verdict.sessionId);
// verdict.verdict === "allow": go ahead
```

`check()` never throws. If the token is missing, or Ogbon doesn't answer within two seconds, you get `challenge` and
`verdict.fallback` says why (`missing_token`, `timeout`, `network_error`, `invalid_secret_key` and so on). Use
`verdict()` instead if you want errors thrown.

## Express middleware

```ts
app.post("/signup", express.json(), ogbon.protect({ action: "signup" }), (req, res) => {
  // Only reached when Ogbon allowed the request. The verdict is on req.ogbon.
});
```

Blocked requests, challenges and requests without a token get HTTP 403 with
`{ "error": { "code": "request_rejected", "message": "Request could not be completed" } }`. Pass
`onChallenge: "next"` to handle challenges in the route, or `onReject` to send your own response. Set
`app.set("trust proxy", ...)` behind a load balancer so `req.ip` is the end user's IP.

## Next.js, Hono, Bun, Deno and Workers

```ts
export async function POST(request: Request) {
  const { email } = await request.json();
  const verdict = await ogbon.checkRequest(request, { action: "signup", email });
  if (verdict.verdict !== "allow") return Response.json({ error: "Sign up could not be completed" }, { status: 403 });
  // ...
}
```

## Challenges, events and webhooks

```ts
// After a challenge, tell Ogbon how it went
await ogbon.reportOutcome(verdict.sessionId!, { status: "passed", kind: "email_otp", attempts: 1 });

// Tell Ogbon what happened after you allowed a request
await ogbon.reportEvent({ event: "login_failed", sessionId: verdict.sessionId, email });

// Check a webhook came from Ogbon (use the raw body)
app.post("/webhooks/ogbon", express.raw({ type: "application/json" }), async (req, res) => {
  const event = await ogbon.webhooks.verify(req.body, req.get("Ogbon-Signature"), process.env.OGBON_WEBHOOK_SECRET!);
  res.sendStatus(200);
});
```

## Link the devices behind one attack

Pass `links` with a number that says who someone is, such as a phone, student or application number. Ogbon uses it to find
the other devices in the same attack. The value is scrambled with your secret key before it leaves your server, so Ogbon
can match it but not read it. [Read the guide](https://ogbon.com/docs/guides/linking).

```ts
await ogbon.check({ token, action: "signup", email, ip, links: { phone } });
```

## Testing

With a test secret key (`ogb_sec_test_...`), emails containing `+block@` get `block` and emails containing
`+challenge@` get `challenge`. Everything else gets `allow`.

## Licence

MIT
