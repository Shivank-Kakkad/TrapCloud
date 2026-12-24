/**
 * Privacy-conscious request-rate guard for public honeypot observations.
 *
 * The rate-limit key is a keyed HMAC fingerprint plus route. It is not a
 * plaintext IP address. Cloudflare's Rate Limiting API is approximate,
 * location-scoped, and locally simulated under Wrangler development.
 */

export interface RateLimitBinding {
  limit(input: { key: string }): Promise<{ success: boolean }>;
}

export type ObservationLimitDecision =
  | "allowed"
  | "limited"
  | "unavailable";

export async function checkObservationRateLimit(
  binding: RateLimitBinding | undefined,
  sourceFingerprint: string | null,
  route: string,
): Promise<ObservationLimitDecision> {
  if (!binding) return "unavailable";

  const safeRoute = /^\/[a-zA-Z0-9/_-]{1,100}$/.test(route)
    ? route
    : "/unknown";
  const key = `${sourceFingerprint ?? "unfingerprinted"}:${safeRoute}`;

  try {
    const result = await binding.limit({ key });
    return result.success ? "allowed" : "limited";
  } catch {
    return "unavailable";
  }
}
