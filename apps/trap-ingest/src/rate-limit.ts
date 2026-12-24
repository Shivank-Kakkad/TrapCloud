/**
 * Privacy-conscious request-rate guard for public honeypot observations.
 *
 * The rate-limit key is a keyed HMAC fingerprint plus route. It is not a
 * plaintext IP address. Cloudflare's Rate Limiting API is approximate and
 * location-scoped; this is an abuse-reduction layer, not a global hard cap.
 */

export interface RateLimitBinding {
  limit(input: { key: string }): Promise<{ success: boolean }>;
}

export async function allowObservation(
  binding: RateLimitBinding | undefined,
  sourceFingerprint: string | null,
  route: string,
): Promise<boolean> {
  // Fail closed for telemetry writes if the production guard is not bound.
  // Decoy responses are still served; only telemetry persistence is skipped.
  if (!binding) return false;

  const safeRoute = /^\/[a-zA-Z0-9/_-]{1,100}$/.test(route)
    ? route
    : "/unknown";
  const key = `${sourceFingerprint ?? "unfingerprinted"}:${safeRoute}`;

  try {
    const result = await binding.limit({ key });
    return result.success;
  } catch {
    // Do not write telemetry when the configured rate guard cannot be checked.
    return false;
  }
}
