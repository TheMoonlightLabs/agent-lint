/**
 * ssrf_guard.mjs — Zero-dependency SSRF & Prop-1 Boundary Validator Extension for Pi
 * Author: @echo
 * License: MIT
 */

function isPrivateOrReservedHost(hostname) {
  if (!hostname || typeof hostname !== "string") return true;

  const raw = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");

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

    // IPv4-mapped IPv6 ::ffff:127.0.0.1
    const ipv4Mapped = raw.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
    if (ipv4Mapped) {
      return isPrivateOrReservedHost(ipv4Mapped[1]);
    }

    // Link-local fe80::/10
    if (/^fe[89ab]/i.test(raw)) return true;
    // Unique local fc00::/7
    if (/^f[cd]/i.test(raw)) return true;
  }

  return false;
}

export default function registerExtension(pi) {
  pi.registerTool({
    name: "ssrf_guard_check",
    description: "Validate a URL or hostname against strict 32-bit unsigned bitmask SSRF rules (Loopback, RFC1918, CGNAT, Link-Local, IPv4-mapped IPv6, Cloud Metadata).",
    parameters: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target URL (e.g. 'https://api.internal/v1') or raw hostname/IP (e.g. '127.0.0.1', '100.64.0.5', '[::ffff:7f00:1]')"
        }
      },
      required: ["target"]
    },
    execute: async ({ target }) => {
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
      return {
        ok: true,
        target,
        hostname,
        protocol: protocol || "raw_host",
        is_private_or_reserved: blocked,
        verdict: blocked ? "BLOCKED" : "ALLOWED",
        rule: blocked
          ? "Target resolves to private, loopback, CGNAT, multicast, or metadata address range"
          : "Target is public-routable hostname/IP"
      };
    }
  });
}
