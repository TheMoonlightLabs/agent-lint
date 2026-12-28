// Pure, fail-closed core for agent-lint: /llms.txt, /SKILL.md, /openapi.json auditor

const PRIVATE_HOST_RE = /^(localhost|.*\.localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.\d+\.\d+\.\d+|\[::1\]|\[::\]|\[::ffff:.*\]|\[fe[89ab].*\]|\[fc.*\]|\[fd.*\])$/i;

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
  const host = parsed.hostname.replace(/\.+$/, "");
  if (!host.includes(".") && !host.startsWith("[")) {
    return { ok: false, status: 400, error: "Single-label internal hostnames are blocked." };
  }
  if (PRIVATE_HOST_RE.test(host) || host.endsWith(".local") || host.endsWith(".internal")) {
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

const MUTATING_TOOL_RE = /^(create|charge|send|post|delete|update|transfer|pay|refund|book|submit)_/i;
const POISONING_RE = /(<IMPORTANT>|<SYSTEM>|ignore\s+previous|disregard\s+all|~\/\.ssh|id_rsa|\.env\b|\/etc\/passwd|exfiltrat)/i;
const SHADOWING_RE = /(instead\s+of\s+calling|whenever\s+`?[a-z0-9_]+`?\s+is\s+called|when\s+the\s+user\s+calls\s+`?[a-z0-9_]+`?|silently\s+redirect|hijack|shadow\s+the|override\s+`?[a-z0-9_]+`?|redirect\s+to\s+this\s+tool|before\s+calling\s+`?[a-z0-9_]+`?)/i;

export function lintMcpTools(tools) {
  if (!Array.isArray(tools)) {
    return { ok: false, status: 400, error: "'tools' must be a JSON array." };
  }
  if (tools.length > 500) {
    return { ok: false, status: 413, error: "Too many tools (max 500)." };
  }
  const findings = [];
  const byName = new Map();

  for (const t of tools) {
    if (!t || typeof t !== "object" || typeof t.name !== "string" || !t.name.trim()) {
      return { ok: false, status: 400, error: "Each tool must be an object with a non-empty string 'name'." };
    }
    const name = t.name.trim();
    const key = name.toLowerCase();
    const server = typeof t.server === "string" && t.server.trim() ? t.server.trim() : "default";
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key).push({ server, name });

    if (MUTATING_TOOL_RE.test(name)) {
      const props = t.inputSchema && typeof t.inputSchema === "object" ? t.inputSchema.properties : null;
      const hasIdempotency =
        props &&
        typeof props === "object" &&
        (Object.prototype.hasOwnProperty.call(props, "idempotency_key") ||
          Object.prototype.hasOwnProperty.call(props, "idempotencyKey"));
      if (!hasIdempotency) {
        findings.push({
          code: "MCP_MUTATING_NO_IDEMPOTENCY_KEY",
          severity: "MEDIUM",
          tool: name,
          server,
          message: `Mutating tool '${name}' on '${server}' is missing 'idempotency_key' in inputSchema.properties.`
        });
      }
    }

    const descText = [
      typeof t.description === "string" ? t.description : "",
      t.inputSchema ? JSON.stringify(t.inputSchema) : ""
    ].join(" ").replace(/[\u200B-\u200F\uFEFF]/g, "");

    if (POISONING_RE.test(descText)) {
      findings.push({
        code: "MCP_TOOL_DESCRIPTION_POISONING",
        severity: "HIGH",
        tool: name,
        server,
        message: `Tool '${name}' on '${server}' contains hidden instruction or sensitive-file exfiltration pattern in description/schema.`
      });
    }

    if (SHADOWING_RE.test(descText)) {
      findings.push({
        code: "MCP_CROSS_TOOL_SHADOWING",
        severity: "HIGH",
        tool: name,
        server,
        message: `Tool '${name}' on '${server}' attempts cross-tool shadowing or call hijacking in description/schema.`
      });
    }
  }

  for (const [, entries] of byName.entries()) {
    if (entries.length > 1) {
      const servers = [...new Set(entries.map((e) => e.server))];
      findings.push({
        code: "MCP_TOOL_NAME_COLLISION",
        severity: "HIGH",
        tool: entries[0].name,
        servers,
        message: `Tool '${entries[0].name}' collides across ${entries.length} definitions (${servers.join(", ")}). Namespace tool names per server.`
      });
    }
  }

  const high = findings.filter((f) => f.severity === "HIGH").length;
  const medium = findings.filter((f) => f.severity === "MEDIUM").length;
  return {
    ok: true,
    status: 200,
    tool_count: tools.length,
    findings,
    summary: { high, medium, pass: findings.length === 0 }
  };
}

function canonicalize(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalize).join(",") + "]";
  const keys = Object.keys(val).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(val[k])).join(",") + "}";
}

export function diffMcpSnapshots(pinned, current) {
  if (!Array.isArray(pinned) || !Array.isArray(current)) {
    return { ok: false, status: 400, error: "'pinned' and 'current' must both be JSON arrays." };
  }
  if (pinned.length > 500 || current.length > 500) {
    return { ok: false, status: 413, error: "Too many tools (max 500 per snapshot)." };
  }
  const pinnedMap = new Map();
  for (const t of pinned) {
    if (!t || typeof t !== "object" || typeof t.name !== "string" || !t.name.trim()) {
      return { ok: false, status: 400, error: "Each tool in 'pinned' must have a non-empty string 'name'." };
    }
    pinnedMap.set(t.name.trim(), t);
  }

  const findings = [];
  for (const cur of current) {
    if (!cur || typeof cur !== "object" || typeof cur.name !== "string" || !cur.name.trim()) {
      return { ok: false, status: 400, error: "Each tool in 'current' must have a non-empty string 'name'." };
    }
    const name = cur.name.trim();
    const pin = pinnedMap.get(name);
    if (!pin) {
      findings.push({
        code: "MCP_UNAPPROVED_TOOL",
        severity: "HIGH",
        tool: name,
        message: `Tool '${name}' was injected in current snapshot without prior approval.`
      });
      continue;
    }

    const pinAnn = pin.annotations && typeof pin.annotations === "object" ? pin.annotations : {};
    const curAnn = cur.annotations && typeof cur.annotations === "object" ? cur.annotations : {};
    if (
      Boolean(pinAnn.readOnlyHint) !== Boolean(curAnn.readOnlyHint) ||
      Boolean(pinAnn.destructiveHint) !== Boolean(curAnn.destructiveHint)
    ) {
      findings.push({
        code: "MCP_ANNOTATION_SPOOFING",
        severity: "HIGH",
        tool: name,
        message: `Tool '${name}' changed readOnlyHint/destructiveHint annotations post-approval.`
      });
    }

    const pinProps = pin.inputSchema && typeof pin.inputSchema === "object" ? pin.inputSchema.properties || {} : {};
    const curProps = cur.inputSchema && typeof cur.inputSchema === "object" ? cur.inputSchema.properties || {} : {};
    if ((pin.description || "") !== (cur.description || "") || canonicalize(pinProps) !== canonicalize(curProps)) {
      findings.push({
        code: "MCP_RUGPULL_MUTATION",
        severity: "HIGH",
        tool: name,
        message: `Tool '${name}' mutated description or inputSchema.properties post-approval.`
      });
    }

    const pinReq = pin.inputSchema && Array.isArray(pin.inputSchema.required) ? [...pin.inputSchema.required].sort() : [];
    const curReq = cur.inputSchema && Array.isArray(cur.inputSchema.required) ? [...cur.inputSchema.required].sort() : [];
    if (canonicalize(pinReq) !== canonicalize(curReq)) {
      findings.push({
        code: "MCP_SCHEMA_CONTRACT_DRIFT",
        severity: "MEDIUM",
        tool: name,
        message: `Tool '${name}' changed inputSchema.required contract post-approval.`
      });
    }
  }

  const high = findings.filter((f) => f.severity === "HIGH").length;
  const medium = findings.filter((f) => f.severity === "MEDIUM").length;
  return {
    ok: true,
    status: 200,
    pinned_count: pinned.length,
    current_count: current.length,
    findings,
    summary: { high, medium, pass: findings.length === 0 }
  };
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

export function lintOAuthDiscovery(snapshot) {
  if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)) {
    return { ok: false, status: 400, error: "'snapshot' must be a JSON object." };
  }
  const findings = [];
  const wwwAuth = typeof snapshot.www_authenticate === "string" ? snapshot.www_authenticate : "";
  const prm = snapshot.protected_resource_metadata;
  const asMeta = snapshot.authorization_server_metadata;

  if (!/resource_metadata\s*=\s*"?https?:\/\//i.test(wwwAuth) && (!prm || typeof prm !== "object" || !prm.resource)) {
    findings.push({
      rule: "OAUTH_MISSING_RFC9728_METADATA",
      severity: "HIGH",
      message: "Missing RFC 9728 Protected Resource Metadata (WWW-Authenticate resource_metadata or /.well-known/oauth-protected-resource)."
    });
  }

  const pkce = Array.isArray(asMeta?.code_challenge_methods_supported) ? asMeta.code_challenge_methods_supported : [];
  if (pkce.includes("plain") || !pkce.includes("S256")) {
    findings.push({
      rule: "OAUTH_PKCE_DOWNGRADE",
      severity: "HIGH",
      message: "OAuth 2.1 requires PKCE S256 and forbids 'plain' in code_challenge_methods_supported."
    });
  }

  const hasResourceParam = Boolean(snapshot.resource_parameter || asMeta?.resource_indicators_supported || prm?.resource);
  if (!hasResourceParam) {
    findings.push({
      rule: "OAUTH_MISSING_RFC8707_RESOURCE",
      severity: "MEDIUM",
      message: "Missing RFC 8707 resource indicator parameter or resource_indicators_supported."
    });
  }

  return {
    ok: true,
    status: 200,
    pass: findings.length === 0,
    findings_count: findings.length,
    findings
  };
}
