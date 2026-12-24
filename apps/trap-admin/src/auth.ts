import { createRemoteJWKSet, jwtVerify } from "jose";

/**
 * Local development authentication uses a random bearer token.
 * Production authentication uses the signed Cloudflare Access assertion.
 *
 * Production must set AUTH_MODE=cloudflare-access, CF_ACCESS_TEAM_DOMAIN,
 * and CF_ACCESS_AUD. There is deliberately no bearer-token fallback in
 * Cloudflare Access mode.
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

type AdminAuthEnv = {
  AUTH_MODE?: string;
  ADMIN_API_TOKEN?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
};

type RemoteJwks = ReturnType<typeof createRemoteJWKSet>;
const remoteJwksCache = new Map<string, RemoteJwks>();

function validatedTeamDomain(value: string | undefined): string | null {
  if (!value) return null;

  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" ||
      !/^[a-z0-9-]+\.cloudflareaccess\.com$/i.test(url.hostname) ||
      url.pathname !== "/" ||
      url.search ||
      url.hash ||
      url.port
    ) {
      return null;
    }

    return url.origin;
  } catch {
    return null;
  }
}

function getRemoteJwks(teamDomain: string): RemoteJwks {
  const cached = remoteJwksCache.get(teamDomain);
  if (cached) return cached;

  const keySet = createRemoteJWKSet(
    new URL("/cdn-cgi/access/certs", teamDomain),
  );
  remoteJwksCache.set(teamDomain, keySet);
  return keySet;
}

export async function verifyCloudflareAccess(
  request: Request,
  teamDomainValue: string | undefined,
  audience: string | undefined,
): Promise<boolean> {
  const teamDomain = validatedTeamDomain(teamDomainValue);
  if (!teamDomain || !audience?.trim()) return false;

  const token = request.headers.get("cf-access-jwt-assertion");
  if (!token || token.length > 16_384) return false;

  try {
    const { payload } = await jwtVerify(
      token,
      getRemoteJwks(teamDomain),
      {
        issuer: teamDomain,
        audience,
        algorithms: ["RS256"],
      },
    );

    // Access application tokens must be time-bound. jwtVerify validates exp
    // and nbf when present; require exp to prevent accepting an unbounded JWT.
    return typeof payload.exp === "number";
  } catch {
    return false;
  }
}

export async function verifyAdminRequest(
  request: Request,
  env: AdminAuthEnv,
): Promise<boolean> {
  if (env.AUTH_MODE === "cloudflare-access") {
    return verifyCloudflareAccess(
      request,
      env.CF_ACCESS_TEAM_DOMAIN,
      env.CF_ACCESS_AUD,
    );
  }

  if (env.AUTH_MODE && env.AUTH_MODE !== "local-token") {
    return false;
  }

  // Unset AUTH_MODE preserves the pre-v0.8 local development workflow.
  // Production Wrangler configuration must explicitly set cloudflare-access.
  return verifyBearerToken(request, env.ADMIN_API_TOKEN);
}
