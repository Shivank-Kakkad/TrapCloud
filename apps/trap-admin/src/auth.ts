/**
 * Minimal bearer-token authentication for the private TrapCloud admin API.
 *
 * Configure ADMIN_API_TOKEN only through a local .dev.vars file or a
 * Cloudflare Worker secret. Cloudflare Access should additionally protect
 * the deployed Worker before public deployment.
 */

function constantTimeEqual(left: string, right: string): boolean {
  const encoder = new TextEncoder();
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  const length = Math.max(a.length, b.length);
  let difference = a.length ^ b.length;

  for (let index = 0; index < length; index += 1) {
    difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  }

  return difference === 0;
}

export function verifyBearerToken(
  request: Request,
  expectedToken: string | undefined,
): boolean {
  if (!expectedToken || new TextEncoder().encode(expectedToken).byteLength < 32) {
    return false;
  }

  const authorization = request.headers.get("authorization") ?? "";
  const match = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(authorization);

  if (!match) return false;

  return constantTimeEqual(match[1], expectedToken);
}
