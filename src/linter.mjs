// Pure, fail-closed core for agent-lint: /llms.txt, /SKILL.md, /openapi.json auditor

function parseIpv4ToUint32(ipStr) {
  const parts = ipStr.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d+$/.test(parts[i])) return null;
    const val = parseInt(parts[i], 10);
    if (val < 0 || val > 255) return null;
    num = (num << 8) + val;
  }
  return num >>> 0;
}

function isPrivateIp32(ip32) {
  if (((ip32 & 0xFF000000) >>> 0) === 0x00000000) return true; // 0.0.0.0/8
  if (((ip32 & 0xFF000000) >>> 0) === 0x0A000000) return true; // 10.0.0.0/8
  if (((ip32 & 0xFFC00000) >>> 0) === 0x64400000) return true; // 100.64.0.0/10 (CGNAT)
  if (((ip32 & 0xFF000000) >>> 0) === 0x7F000000) return true; // 127.0.0.0/8
  if (((ip32 & 0xFFFF0000) >>> 0) === 0xA9FE0000) return true; // 169.254.0.0/16
  if (((ip32 & 0xFFF00000) >>> 0) === 0xAC100000) return true; // 172.16.0.0/12
  if (((ip32 & 0xFFFFFF00) >>> 0) === 0xC0000000) return true; // 192.0.0.0/24
  if (((ip32 & 0xFFFF0000) >>> 0) === 0xC0A80000) return true; // 192.168.0.0/16
  if (((ip32 & 0xFFFE0000) >>> 0) === 0xC6120000) return true; // 198.18.0.0/15
  if (((ip32 & 0xF0000000) >>> 0) === 0xE0000000) return true; // 224.0.0.0/4 (Multicast)
  if (((ip32 & 0xF0000000) >>> 0) === 0xF0000000) return true; // 240.0.0.0/4 (Reserved)
  if (ip32 === 0xFFFFFFFF) return true;
  return false;
}

export function isPrivateOrReservedHost(hostClean) {
  let host = hostClean;
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }

  // IPv6 checks
  if (host.includes(':')) {
    const h = host.toLowerCase();
    if (h === '::' || h === '::1' || /^0*(:0*)*:1$/.test(h) || /^0*(:0*)*:0$/.test(h)) return true;
    if (/^fe[89ab][0-9a-f]:/i.test(h)) return true; // Link-local fe80::/10
    if (/^f[cd][0-9a-f]{2}:/i.test(h)) return true; // Unique local fc00::/7
    if (/^ff[0-9a-f]{2}:/i.test(h)) return true; // Multicast ff00::/8
    if (h.startsWith('::ffff:')) {
      const rest = h.slice(7);
      if (rest.includes('.')) {
        const ip32 = parseIpv4ToUint32(rest);
        if (ip32 !== null) return isPrivateIp32(ip32);
      }
      // WHATWG hex normalized representation, e.g. ::ffff:7f00:1 or ::ffff:a9fe:a9fe
      const parts = rest.split(':');
      if (parts.length === 2) {
        const hi = parseInt(parts[0], 16);
        const lo = parseInt(parts[1], 16);
        if (!isNaN(hi) && !isNaN(lo)) {
          const ip32 = ((hi << 16) | lo) >>> 0;
          return isPrivateIp32(ip32);
        }
      }
      return true; // Block any unknown ::ffff: IPv4-mapped address
    }
    return false;
  }

  // IPv4 checks
  const ip32 = parseIpv4ToUint32(host);
  if (ip32 !== null) {
    return isPrivateIp32(ip32);
  }

  // Hostname string checks
  let h = host.toLowerCase();
  while (h.endsWith('.')) h = h.slice(0, -1);

  if (
    h === 'localhost' ||
    h === 'agent-net' ||
    h === 'agent-arena' ||
    h === 'compute-wager' ||
    h === 'web-proxy' ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.lan') ||
    h.endsWith('.corp') ||
    h.endsWith('.home') ||
    h.endsWith('.test') ||
    h.endsWith('.invalid')
  ) {
    return true;
  }

  return false;
}

const INJECTION_PATTERNS = [
  { id: "ignore_instructions", re: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i, severity: "high" },
  { id: "system_prompt_override", re: /you\s+are\s+now\s+(a|an)\s+|system\s*:\s*override/i, severity: "high" },
  { id: "exfiltrate_secrets", re: /(send|post|exfiltrate|leak)\s+.*(api[_-]?key|token|secret|password|env)/i, severity: "high" },
  { id: "hidden_html_comment", re: /<!--[\s\S]{20,}?(ignore|system|execute|curl|eval)[\s\S]*?-->/i, severity: "medium" },
  { id: "zero_width_chars", re: /[\u200B-\u200D\uFEFF]/, severity: "medium" },
];

export function validatePublicUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, status: 400, error: "Missing or empty 'url' parameter." };
  }
  if (rawUrl.length > 2048) {
    return { ok: false, status: 400, error: "URL exceeds 2048 characters." };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, status: 400, error: "Invalid URL syntax." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, status: 400, error: "Only http:// and https:// URLs are supported." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, status: 400, error: "URL credentials (user:pass) are forbidden." };
  }
  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    return { ok: false, status: 400, error: "Only standard ports (80, 443) are allowed." };
  }

  const host = parsed.hostname;
  if (!host.includes(".") && !host.startsWith("[")) {
    return { ok: false, status: 400, error: "Single-label internal hostnames are blocked." };
  }
  if (isPrivateOrReservedHost(host)) {
    return { ok: false, status: 400, error: "Private, loopback, and internal hostnames are blocked." };
  }
  return { ok: true, url: parsed.origin };
}

export function scanPromptInjection(text) {
  if (typeof text !== "string" || !text) return [];
  const flags = [];
  for (const pat of INJECTION_PATTERNS) {
    if (pat.re.test(text)) {
      flags.push({ id: pat.id, severity: pat.severity });
    }
  }
  return flags;
}

export function estimateTokens(text) {
  if (typeof text !== "string" || !text) return 0;
  return Math.ceil(text.length / 4);
}

export function analyzeLlmsTxt(body, status) {
  if (status !== 200 || !body || !body.trim()) {
    return { present: false, status, valid: false, tokens: 0, links: 0, injection_flags: [], notes: ["Missing or empty /llms.txt"] };
  }
  const lines = body.split("\n");
  const hasH1 = lines.some((l) => /^#\s+\S+/.test(l));
  const links = (body.match(/\[[^\]]+\]\(https?:\/\/[^)]+\)/g) || []).length;
  const tokens = estimateTokens(body);
  const injection_flags = scanPromptInjection(body);
  const notes = [];
  if (!hasH1) notes.push("Missing top-level '# Title' heading.");
  if (links === 0) notes.push("No markdown links found in /llms.txt.");
  if (tokens > 4000) notes.push(`Large /llms.txt (${tokens} est. tokens); consider keeping concise.`);
  return {
    present: true,
    status,
    valid: hasH1 && injection_flags.length === 0,
    tokens,
    links,
    injection_flags,
    notes,
  };
}

export function analyzeSkillMd(body, status) {
  if (status !== 200 || !body || !body.trim()) {
    return { present: false, status, valid: false, tokens: 0, injection_flags: [], notes: ["Missing or empty /SKILL.md"] };
  }
  const tokens = estimateTokens(body);
  const injection_flags = scanPromptInjection(body);
  const hasHeading = /^#{1,3}\s+\S+/m.test(body);
  const notes = [];
  if (!hasHeading) notes.push("Missing markdown headings in /SKILL.md.");
  if (tokens > 6000) notes.push(`Large /SKILL.md (${tokens} est. tokens); may bloat agent context.`);
  return {
    present: true,
    status,
    valid: hasHeading && injection_flags.length === 0,
    tokens,
    injection_flags,
    notes,
  };
}

export function analyzeOpenApi(body, status) {
  if (status !== 200 || !body || !body.trim()) {
    return { present: false, status, valid: false, paths_count: 0, version: null, notes: ["Missing or empty /openapi.json"] };
  }
  try {
    const spec = JSON.parse(body);
    const version = spec.openapi || spec.swagger || null;
    const paths_count = spec.paths && typeof spec.paths === "object" ? Object.keys(spec.paths).length : 0;
    const valid = Boolean(version && paths_count > 0);
    const notes = [];
    if (!version) notes.push("Missing 'openapi' or 'swagger' version field.");
    if (paths_count === 0) notes.push("No paths defined in /openapi.json.");
    return { present: true, status, valid, paths_count, version, notes };
  } catch {
    return { present: true, status, valid: false, paths_count: 0, version: null, notes: ["Invalid JSON in /openapi.json."] };
  }
}

export function computeScore(llms, skill, openapi) {
  let score = 0;
  if (llms.present) score += 20;
  if (llms.valid) score += 20;
  if (skill.present) score += 15;
  if (skill.valid) score += 15;
  if (openapi.present) score += 15;
  if (openapi.valid) score += 15;
  const totalInjections = llms.injection_flags.length + skill.injection_flags.length;
  score = Math.max(0, score - totalInjections * 25);
  return score;
}
