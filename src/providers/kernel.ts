import { Kernel } from "@onkernel/sdk";
import type { Provider } from "../types.js";

// A cached federated access token plus the instant it stops being usable.
// Five-minute tokens outlive a single attempt by a wide margin, so caching one
// keeps the exchange off every fetch's latency; refreshed a minute early so a
// request never races its own expiry.
let federatedToken: { value: string; expiresAt: number } | undefined;

/** Exchange the job's GitHub OIDC token for a short-lived Kernel access token. */
async function federatedAccessToken(ruleId: string, signal: AbortSignal): Promise<string> {
  if (federatedToken && federatedToken.expiresAt > Date.now() + 60_000) return federatedToken.value;

  const authBase = process.env.KERNEL_AUTH_BASE_URL ?? "https://auth.onkernel.com";
  const apiBase = process.env.KERNEL_BASE_URL ?? "https://api.onkernel.com";
  const oidcUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const oidcToken = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!oidcUrl || !oidcToken) {
    throw new Error(
      "no Kernel credential: set KERNEL_API_KEY, or run in GitHub Actions with KERNEL_FEDERATION_RULE_ID set (workload identity federation)"
    );
  }

  const oidc = await fetch(`${oidcUrl}&audience=${encodeURIComponent(authBase)}`, {
    headers: { Authorization: `Bearer ${oidcToken}` },
    signal,
  });
  if (!oidc.ok) throw new Error(`GitHub OIDC token request failed: HTTP ${oidc.status}`);
  const { value } = (await oidc.json()) as { value?: string };
  if (!value) throw new Error("the GitHub OIDC token request returned no token");

  const exchange = await fetch(`${authBase}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: value,
      federation_rule_id: ruleId,
      resource: apiBase,
    }),
    signal,
  });
  if (!exchange.ok) {
    throw new Error(`Kernel federation exchange failed: HTTP ${exchange.status} ${await exchange.text()}`);
  }
  const payload = (await exchange.json()) as { access_token?: string; expires_in?: number };
  if (!payload.access_token) throw new Error("the Kernel federation exchange returned no access token");
  federatedToken = { value: payload.access_token, expiresAt: Date.now() + (payload.expires_in ?? 300) * 1000 };
  return federatedToken.value;
}

/** The credential this process fetches with: KERNEL_API_KEY, or a federated token. */
export async function kernelAccessToken(signal: AbortSignal): Promise<string> {
  const apiKey = process.env.KERNEL_API_KEY;
  if (apiKey) return apiKey;
  const ruleId = process.env.KERNEL_FEDERATION_RULE_ID;
  if (ruleId) return federatedAccessToken(ruleId, signal);
  throw new Error(
    "no Kernel credential: set KERNEL_API_KEY, or set KERNEL_FEDERATION_RULE_ID inside GitHub Actions (workload identity federation)"
  );
}

/**
 * Credential preflight for orchestrators: resolves the credential the same way
 * fetch does and checks it against the API, without opening a browser session.
 * Throws the same message fetch would produce when no credential exists, so a
 * dispatch fails before its first attempt rather than after all of them.
 */
export async function kernelCredentialReady(): Promise<void> {
  const k = new Kernel({ apiKey: await kernelAccessToken(new AbortController().signal) });
  await k.auth.context.retrieve();
}

/** Kernel — one stealth browser fetch per attempt. */
export const kernel: Provider = {
  name: "kernel",
  // No single env var means "ready": KERNEL_API_KEY works everywhere, while a
  // GitHub Actions job can instead federate under KERNEL_FEDERATION_RULE_ID.
  // The CLI's env-key check cannot express that disjunction, so this provider
  // is always active and reports a missing credential per attempt (and the
  // eval runner preflights it before a dispatch spends anything).
  envKeys: [],
  async fetch(url, { timeoutMs, signal }) {
    const startedAt = Date.now();
    const k = new Kernel({ apiKey: await kernelAccessToken(signal) });
    const session = await k.browsers.create({
      // Kernel's strongest standard bypass configuration: a stealth headful
      // browser on the default stealth proxy, the same shape the bot-detection
      // vendor bench runs as its baseline.
      stealth: true,
      headless: false,
      timeout_seconds: Math.ceil(timeoutMs / 1000) + 30,
    });
    // The harness races fetch against a deadline and abandons the losing
    // promise, so the abort signal is the only cleanup a timed-out attempt
    // gets. Fire-and-forget there: the attempt is already over.
    const abandon = () => void k.browsers.deleteByID(session.session_id).catch(() => {});
    signal.addEventListener("abort", abandon, { once: true });
    try {
      const remainingMs = () => Math.max(1000, timeoutMs - (Date.now() - startedAt));
      const execution = await k.browsers.playwright.execute(session.session_id, {
        code: `const response = await page.goto(${JSON.stringify(url)}, {
  waitUntil: "domcontentloaded",
  timeout: ${remainingMs()},
});
return { statusCode: response ? response.status() : 0, body: await page.content() };`,
        timeout_sec: Math.ceil(remainingMs() / 1000),
      });
      if (!execution.success) {
        throw new Error(execution.error ?? execution.stderr ?? "Kernel playwright execution failed");
      }
      const { statusCode, body } = execution.result as { statusCode: number; body: string };
      return { body, statusCode };
    } finally {
      signal.removeEventListener("abort", abandon);
      // Awaited, so an attempt's latency is the full one-shot fetch through the
      // API: session create, navigate, content read, session delete.
      await k.browsers.deleteByID(session.session_id).catch(() => {});
    }
  },
};
