const encoder = new TextEncoder();

/** The same value written two ways, such as `ST-113` and `st-113 `, should match. */
function tidy(name: string, value: string): string {
  const text = value.trim().replace(/\s+/g, " ").toLowerCase();
  return name.startsWith("phone") && /^[+\d\s().-]+$/.test(text) ? text.replace(/[\s().-]/g, "") : text;
}

/** Scrambles each value with the secret key, so it leaves your server as something Ogbon can match but not read. */
export async function scrambleLinks(links: Record<string, string | number | null | undefined> | undefined, secretKey: string): Promise<Record<string, string> | undefined> {
  const given = Object.entries(links ?? {}).map(([name, value]) => [name, tidy(name, String(value ?? ""))] as const).filter(([, value]) => value);
  if (!given.length) return undefined;
  const key = await crypto.subtle.importKey("raw", encoder.encode(secretKey), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const out: Record<string, string> = {};
  for (const [name, value] of given) {
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
    out[name] = Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return out;
}
