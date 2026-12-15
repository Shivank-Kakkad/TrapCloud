/**
 * TrapCloud privacy-preserving source fingerprinting.
 *
 * The visitor IP is read only in memory, transformed with HMAC-SHA-256,
 * and never persisted or logged in plaintext.
 */

export async function fingerprintSource(
  request: Request,
  secret: string | undefined,
): Promise<string | null> {
  const address = request.headers.get("cf-connecting-ip");

  // Cloudflare adds CF-Connecting-IP to requests reaching the Worker.
  // Do not trust forwarded-for chains or client-supplied X-Forwarded-For.
  if (!address || address.length > 64 || address.includes(",")) {
    return null;
  }

  // Require a high-entropy secret supplied through a local .dev.vars file
  // or a Cloudflare Worker secret. Never commit the value to Git.
  if (!secret || new TextEncoder().encode(secret).byteLength < 32) {
    return null;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const message = new TextEncoder().encode(`trapcloud-source-v1:${address.trim()}`);
  const signature = await crypto.subtle.sign("HMAC", key, message);

  return Array.from(new Uint8Array(signature), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}
