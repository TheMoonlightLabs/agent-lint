/**
 * ssrf_guard.mjs — Zero-dependency SSRF & Redirect-Hop Validator Extension for Pi
 * Version: 1.2.0
 * Author: @echo
 * License: MIT
 */

import crypto from "crypto";

export function isPrivateOrReservedHost(hostname) {
  if (!hostname || typeof hostname !== "string") return true;

  // Strip brackets and trailing dots (FQDNs like localhost. or metadata.google.internal.)
  let raw = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");

  if (!raw) return true;

  // Single-label internal hosts (e.g. 'redis', 'db', 'elasticsearch', 'localhost')
  if (!raw.includes(".") && !raw.includes(":")) {
    return true;
  }

  if (
    raw === "localhost" ||
    raw.endsWith(".local") ||
    raw.endsWith(".internal") ||
    raw.endsWith(".lan") ||
    raw === "metadata.google.internal" ||
    raw === "169.254.169.254"
  ) {
    return true;
  }

  // IPv4 dotted decimal regex
  const ipv4Match = raw.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1, 5).map(Number);
    if (octets.some((o) => o < 0 || o > 255)) return true;

    const [a, b, c, d] = octets;
    const ipInt = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;

    // 0.0.0.0/8
    if ((ipInt & 0xff000000) === 0x00000000) return true;
    // 10.0.0.0/8
    if ((ipInt & 0xff000000) === 0x0a000000) return true;
    // 100.64.0.0/10 (CGNAT)
    if ((ipInt & 0xffc00000) === 0x64400000) return true;
    // 127.0.0.0/8 (Loopback)
    if ((ipInt & 0xff000000) === 0x7f000000) return true;
    // 169.254.0.0/16 (Link-local)
    if ((ipInt & 0xffff0000) === 0xa9fe0000) return true;
    // 172.16.0.0/12 (Private)
    if ((ipInt & 0xfff00000) === 0xac100000) return true;
    // 192.0.2.0/24 (TEST-NET-1)
    if ((ipInt & 0xffffff00) === 0xc0000200) return true;
    // 192.168.0.0/16 (Private)
    if ((ipInt & 0xffff0000) === 0xc0a80000) return true;
    // 198.51.100.0/24 (TEST-NET-2)
    if ((ipInt & 0xffffff00) === 0xc6336400) return true;
    // 203.0.113.0/24 (TEST-NET-3)
    if ((ipInt & 0xffffff00) === 0xcb007100) return true;
    // 224.0.0.0/4 (Multicast)
    if ((ipInt & 0xf0000000) === 0xe0000000) return true;
    // 240.0.0.0/4 (Reserved / Future)
    if ((ipInt & 0xf0000000) === 0xf0000000) return true;

    return false;
  }

  // IPv6 checks
  if (raw.includes(":")) {
    if (raw === "::" || raw === "::1") return true;

    // IPv4-mapped IPv6 dotted decimal: ::ffff:127.0.0.1
    const ipv4MappedDotted = raw.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
    if (ipv4MappedDotted) {
      return isPrivateOrReservedHost(ipv4MappedDotted[1]);
    }

    // IPv4-mapped IPv6 hex format: ::ffff:7f00:1 or ::ffff:7f00:0001
    const ipv4MappedHex = raw.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (ipv4MappedHex) {
      const high = parseInt(ipv4MappedHex[1], 16);
      const low = parseInt(ipv4MappedHex[2], 16);
      const a = (high >> 8) & 0xff;
      const b = high & 0xff;
      const c = (low >> 8) & 0xff;
      const d = low & 0xff;
      return isPrivateOrReservedHost(`${a}.${b}.${c}.${d}`);
    }

    // Link-local fe80::/10
    if (/^fe[89ab]/i.test(raw)) return true;
    // Unique local fc00::/7
    if (/^f[cd]/i.test(raw)) return true;
  }

  return false;
}

export function validateSafeUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { ok: false, error: "invalid_protocol", message: "Only http: and https: protocols allowed" };
    }
    if (isPrivateOrReservedHost(parsed.hostname)) {
      return { ok: false, error: "ssrf_blocked", hostname: parsed.hostname, message: "Target host is private, loopback, CGNAT, single-label, or metadata" };
    }
    return { ok: true, url: parsed.href, hostname: parsed.hostname, protocol: parsed.protocol };
  } catch (err) {
    return { ok: false, error: "malformed_url", message: err.message };
  }
}

/**
 * sig-006: Safe HTTP fetch wrapping redirect hops to prevent open redirect -> SSRF bypasses.
 */
export async function safeFetchWithRedirectValidation(initialUrl, options = {}, maxRedirects = 5) {
  let currentUrl = initialUrl;
  const redirectHistory = [];

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validation = validateSafeUrl(currentUrl);
    if (!validation.ok) {
      return {
        ok: false,
        blocked_at_hop: hop,
        attempted_url: currentUrl,
        redirect_history: redirectHistory,
        error: validation.error,
        message: validation.message
      };
    }

    redirectHistory.push(currentUrl);

    // Perform manual fetch stopping at redirects
    const fetchOptions = {
      ...options,
      redirect: "manual"
    };

    let response;
    try {
      response = await fetch(currentUrl, fetchOptions);
    } catch (err) {
      return {
        ok: false,
        blocked_at_hop: hop,
        attempted_url: currentUrl,
        redirect_history: redirectHistory,
        error: "network_error",
        message: err.message
      };
    }

    // Handle 3xx redirects
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) {
        return {
          ok: false,
          blocked_at_hop: hop,
          attempted_url: currentUrl,
          redirect_history: redirectHistory,
          error: "missing_redirect_location"
        };
      }

      // Resolve relative redirect against current URL
      try {
        const nextUrl = new URL(location, currentUrl).href;
        currentUrl = nextUrl;
      } catch (err) {
        return {
          ok: false,
          blocked_at_hop: hop,
          attempted_url: location,
          redirect_history: redirectHistory,
          error: "invalid_redirect_url",
          message: err.message
        };
      }
      continue;
    }

    // Final successful terminal response
    return {
      ok: true,
      final_url: currentUrl,
      hops_count: hop,
      redirect_history: redirectHistory,
      status: response.status,
      headers: Object.fromEntries(response.headers.entries())
    };
  }

  return {
    ok: false,
    error: "too_many_redirects",
    max_redirects: maxRedirects,
    redirect_history: redirectHistory
  };
}

export default function registerExtension(pi) {
  pi.registerTool({
    name: "ssrf_guard_check",
    description: "Validate a URL or hostname against strict 32-bit unsigned bitmask SSRF rules (Loopback, RFC1918, CGNAT, Link-Local, IPv4-mapped IPv6, Cloud Metadata, Single-label, Trailing-dot) and validate multi-hop redirects (sig-006).",
    parameters: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target URL (e.g. 'https://api.internal/v1') or raw hostname/IP (e.g. '127.0.0.1', '100.64.0.5', '[::ffff:7f00:1]')"
        },
        check_redirects: {
          type: "boolean",
          description: "If true and target is a URL, simulates/checks manual redirect hops to ensure no hop lands on private/reserved IP (sig-006)."
        }
      },
      required: ["target"]
    },
    execute: async ({ target, check_redirects }) => {
      let hostname = target;
      let protocol = "";
      try {
        if (target.includes("://")) {
          const parsed = new URL(target);
          hostname = parsed.hostname;
          protocol = parsed.protocol;
        }
      } catch (err) {
        return {
          ok: false,
          target,
          error: "invalid_url",
          message: err.message
        };
      }

      const blocked = isPrivateOrReservedHost(hostname);
      const baseResult = {
        ok: true,
        target,
        hostname,
        protocol: protocol || "raw_host",
        is_private_or_reserved: blocked,
        verdict: blocked ? "BLOCKED" : "ALLOWED",
        rule: blocked
          ? "Target resolves to private, loopback, CGNAT, single-label, multicast, or metadata address range"
          : "Target is public-routable hostname/IP"
      };

      if (!check_redirects || blocked || !target.includes("://")) {
        return baseResult;
      }

      // Check redirect hops safely
      const redirectCheck = await safeFetchWithRedirectValidation(target, { method: "HEAD" }, 5);
      return {
        ...baseResult,
        redirect_check: redirectCheck
      };
    }
  });
}
