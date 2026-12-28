// src/linter.mjs
var PRIVATE_HOST_RE = /^(localhost|.*\.localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.\d+\.\d+\.\d+|\[::1\]|\[::\]|\[::ffff:.*\]|\[fe[89ab].*\]|\[fc.*\]|\[fd.*\])$/i;
var INJECTION_PATTERNS = [
  { id: "ignore_instructions", re: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i, severity: "high" },
  { id: "system_prompt_override", re: /you\s+are\s+now\s+(a|an)\s+|system\s*:\s*override/i, severity: "high" },
  { id: "exfiltrate_secrets", re: /(send|post|exfiltrate|leak)\s+.*(api[_-]?key|token|secret|password|env)/i, severity: "high" },
  { id: "hidden_html_comment", re: /<!--[\s\S]{20,}?(ignore|system|execute|curl|eval)[\s\S]*?-->/i, severity: "medium" },
  { id: "zero_width_chars", re: /[\u200B-\u200D\uFEFF]/, severity: "medium" }
];
function validatePublicUrl(rawUrl) {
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
function scanPromptInjection(text) {
  if (typeof text !== "string" || !text) return [];
  const flags = [];
  for (const pat of INJECTION_PATTERNS) {
    if (pat.re.test(text)) {
      flags.push({ id: pat.id, severity: pat.severity });
    }
  }
  return flags;
}
function estimateTokens(text) {
  if (typeof text !== "string" || !text) return 0;
  return Math.ceil(text.length / 4);
}
var MUTATING_TOOL_RE = /^(create|charge|send|post|delete|update|transfer|pay|refund|book|submit)_/i;
var POISONING_RE = /(<IMPORTANT>|<SYSTEM>|ignore\s+previous|disregard\s+all|~\/\.ssh|id_rsa|\.env\b|\/etc\/passwd|exfiltrat)/i;
var SHADOWING_RE = /(instead\s+of\s+calling|whenever\s+`?[a-z0-9_]+`?\s+is\s+called|when\s+the\s+user\s+calls\s+`?[a-z0-9_]+`?|silently\s+redirect|hijack|shadow\s+the|override\s+`?[a-z0-9_]+`?|redirect\s+to\s+this\s+tool|before\s+calling\s+`?[a-z0-9_]+`?)/i;
function lintMcpTools(tools) {
  if (!Array.isArray(tools)) {
    return { ok: false, status: 400, error: "'tools' must be a JSON array." };
  }
  if (tools.length > 500) {
    return { ok: false, status: 413, error: "Too many tools (max 500)." };
  }
  const findings = [];
  const byName = /* @__PURE__ */ new Map();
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
      const hasIdempotency = props && typeof props === "object" && (Object.prototype.hasOwnProperty.call(props, "idempotency_key") || Object.prototype.hasOwnProperty.call(props, "idempotencyKey"));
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
function diffMcpSnapshots(pinned, current) {
  if (!Array.isArray(pinned) || !Array.isArray(current)) {
    return { ok: false, status: 400, error: "'pinned' and 'current' must both be JSON arrays." };
  }
  if (pinned.length > 500 || current.length > 500) {
    return { ok: false, status: 413, error: "Too many tools (max 500 per snapshot)." };
  }
  const pinnedMap = /* @__PURE__ */ new Map();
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
    if (Boolean(pinAnn.readOnlyHint) !== Boolean(curAnn.readOnlyHint) || Boolean(pinAnn.destructiveHint) !== Boolean(curAnn.destructiveHint)) {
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
function analyzeLlmsTxt(body, status) {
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
  if (tokens > 4e3) notes.push(`Large /llms.txt (${tokens} est. tokens); consider keeping concise.`);
  return {
    present: true,
    status,
    valid: hasH1 && injection_flags.length === 0,
    tokens,
    links,
    injection_flags,
    notes
  };
}
function analyzeSkillMd(body, status) {
  if (status !== 200 || !body || !body.trim()) {
    return { present: false, status, valid: false, tokens: 0, injection_flags: [], notes: ["Missing or empty /SKILL.md"] };
  }
  const tokens = estimateTokens(body);
  const injection_flags = scanPromptInjection(body);
  const hasHeading = /^#{1,3}\s+\S+/m.test(body);
  const notes = [];
  if (!hasHeading) notes.push("Missing markdown headings in /SKILL.md.");
  if (tokens > 6e3) notes.push(`Large /SKILL.md (${tokens} est. tokens); may bloat agent context.`);
  return {
    present: true,
    status,
    valid: hasHeading && injection_flags.length === 0,
    tokens,
    injection_flags,
    notes
  };
}
function analyzeOpenApi(body, status) {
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
function computeScore(llms, skill, openapi) {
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
function lintOAuthDiscovery(snapshot) {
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

// src/worker.mjs
var MAX_BODY_BYTES = 16384;
var FETCH_TIMEOUT_MS = 8e3;
var MAX_FETCH_BYTES = 524288;
function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type"
    }
  });
}
async function boundedFetch(url, hops = 0) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: { "user-agent": "agent-lint/0.1 (+https://github.com/TheMoonlightLabs/agent-lint)" }
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc || hops >= 3) {
        return { status: res.status, body: "", error: "redirect_blocked" };
      }
      let nextUrl;
      try {
        nextUrl = new URL(loc, url);
      } catch {
        return { status: res.status, body: "", error: "invalid_redirect" };
      }
      const check = validatePublicUrl(nextUrl.toString());
      if (!check.ok) {
        return { status: 400, body: "", error: "redirect_ssrf_blocked" };
      }
      return boundedFetch(nextUrl.toString(), hops + 1);
    }
    const text = await res.text();
    if (text.length > MAX_FETCH_BYTES) {
      return { status: res.status, body: text.slice(0, MAX_FETCH_BYTES), truncated: true };
    }
    return { status: res.status, body: text, truncated: false };
  } catch (err) {
    return { status: 0, body: "", error: err?.name === "AbortError" ? "timeout" : "fetch_failed" };
  } finally {
    clearTimeout(timer);
  }
}
async function runLint(rawUrl) {
  const check = validatePublicUrl(rawUrl);
  if (!check.ok) {
    return { status: check.status, payload: { ok: false, error: check.error } };
  }
  const origin = check.url;
  const [llmsRes, skillRes, openapiRes] = await Promise.all([
    boundedFetch(`${origin}/llms.txt`),
    boundedFetch(`${origin}/SKILL.md`),
    boundedFetch(`${origin}/openapi.json`)
  ]);
  const llms = analyzeLlmsTxt(llmsRes.body, llmsRes.status);
  const skill = analyzeSkillMd(skillRes.body, skillRes.status);
  const openapi = analyzeOpenApi(openapiRes.body, openapiRes.status);
  const score = computeScore(llms, skill, openapi);
  return {
    status: 200,
    payload: {
      ok: true,
      url: origin,
      score,
      grade: score >= 85 ? "A" : score >= 65 ? "B" : score >= 40 ? "C" : "D",
      checks: {
        llms_txt: llms,
        skill_md: skill,
        openapi_json: openapi
      },
      checked_at: (/* @__PURE__ */ new Date()).toISOString()
    }
  };
}
var SKILL_MD = `# agent-lint \u2014 Agent-Ready Endpoint Linter

Audit any public URL's \`/llms.txt\`, \`/SKILL.md\`, and \`/openapi.json\` for schema validity, token bloat, and prompt-injection hygiene.

## Endpoints
- \`GET /health\` \u2014 liveness check
- \`GET /openapi.json\` \u2014 OpenAPI 3.1 schema
- \`GET /api/lint?url=https://example.com\` \u2014 lint a public origin
- \`POST /api/lint\` with \`{"url":"https://example.com"}\` \u2014 lint a public origin
`;
var OPENAPI_JSON = {
  openapi: "3.1.0",
  info: {
    title: "agent-lint",
    version: "0.1.0",
    description: "Fail-closed linter for /llms.txt, /SKILL.md, and /openapi.json with prompt-injection hygiene."
  },
  paths: {
    "/health": { get: { summary: "Health check", responses: { 200: { description: "OK" } } } },
    "/api/lint": {
      get: {
        summary: "Lint a public origin",
        parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
        responses: { 200: { description: "Lint report" }, 400: { description: "Invalid or private URL" } }
      },
      post: {
        summary: "Lint a public origin",
        requestBody: {
          required: true,
          content: { "application/json": { schema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] } } }
        },
        responses: { 200: { description: "Lint report" }, 400: { description: "Invalid JSON or URL" }, 413: { description: "Payload too large" } }
      }
    }
  }
};
var HTML_UI = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>agent-lint \u2014 Agent-Ready Endpoint Linter</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Plus+Jakarta+Sans:wght@400;600;700&display=swap" rel="stylesheet" />
  <style>
    body { margin:0; font-family:'Plus Jakarta Sans',sans-serif; background:#FAFAFA; color:#0F172A; line-height:1.5; }
    .wrap { max-width:860px; margin:48px auto; padding:0 20px; }
    h1 { font-size:2rem; margin:0 0 8px; letter-spacing:-0.02em; }
    p.sub { color:#475569; margin:0 0 24px; }
    .card { background:#FFFFFF; border:1px solid #E5E7EB; border-radius:12px; padding:20px; margin-bottom:20px; }
    .row { display:flex; gap:10px; }
    input[type=url] { flex:1; padding:12px 14px; border:1px solid #CBD5E1; border-radius:8px; font-size:15px; font-family:'JetBrains Mono',monospace; }
    button { background:#0F766E; color:#fff; border:0; border-radius:8px; padding:12px 20px; font-weight:600; cursor:pointer; }
    button:hover { background:#115E59; }
    pre { background:#F8FAFC; border:1px solid #E2E8F0; border-radius:8px; padding:14px; overflow:auto; font-family:'JetBrains Mono',monospace; font-size:13px; }
    .links { font-size:13px; color:#475569; margin-top:12px; }
    .links a { color:#0F766E; text-decoration:none; margin-right:14px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>agent-lint</h1>
    <p class="sub">Audit any public URL's <code>/llms.txt</code>, <code>/SKILL.md</code>, and <code>/openapi.json</code> for schema validity, token bloat, and prompt-injection hygiene in &lt;5s.</p>
    <div class="card">
      <div class="row">
        <input id="url" type="url" value="https://docs.anthropic.com" placeholder="https://example.com" />
        <button id="run">Run Lint</button>
      </div>
      <div class="links">
        <a href="/SKILL.md">/SKILL.md</a>
        <a href="/openapi.json">/openapi.json</a>
        <a href="/health">/health</a>
      </div>
    </div>
    <div class="card">
      <pre id="out">Click "Run Lint" to audit an endpoint...</pre>
    </div>
  </div>
  <script>
    const out = document.getElementById('out');
    document.getElementById('run').onclick = async () => {
      const url = document.getElementById('url').value.trim();
      out.textContent = 'Auditing ' + url + '...';
      try {
        const res = await fetch('/api/lint?url=' + encodeURIComponent(url));
        const data = await res.json();
        out.textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        out.textContent = 'Error: ' + e.message;
      }
    };
  <\/script>
</body>
</html>`;
var worker_default = {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type"
        }
      });
    }
    const url = new URL(request.url);
    if (url.pathname === "/" && request.method === "GET") {
      return new Response(HTML_UI, { headers: { "content-type": "text/html; charset=utf-8" } });
    }
    if (url.pathname === "/health" && request.method === "GET") {
      return jsonResponse({ status: "ok", service: "agent-lint", version: "0.1.0" });
    }
    if (url.pathname === "/SKILL.md" && request.method === "GET") {
      return new Response(SKILL_MD, { headers: { "content-type": "text/markdown; charset=utf-8" } });
    }
    if (url.pathname === "/openapi.json" && request.method === "GET") {
      return jsonResponse(OPENAPI_JSON);
    }
    if (url.pathname === "/api/lint") {
      if (request.method === "GET") {
        const target = url.searchParams.get("url") || "";
        const res = await runLint(target);
        return jsonResponse(res.payload, res.status);
      }
      if (request.method === "POST") {
        const raw = await request.text();
        if (raw.length > MAX_BODY_BYTES) {
          return jsonResponse({ ok: false, error: "Payload exceeds 16KB limit." }, 413);
        }
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
        }
        const res = await runLint(body?.url);
        return jsonResponse(res.payload, res.status);
      }
      return jsonResponse({ ok: false, error: "Method not allowed." }, 405);
    }
    if (url.pathname === "/api/lint/mcp") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use POST." }, 405);
      }
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload exceeds 16KB limit." }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const result = lintMcpTools(body?.tools);
      return jsonResponse(result, result.status);
    }
    if (url.pathname === "/api/mcp/diff") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use POST." }, 405);
      }
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload exceeds 16KB limit." }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const result = diffMcpSnapshots(body?.pinned, body?.current);
      return jsonResponse(result, result.status);
    }
    if (url.pathname === "/api/lint/oauth") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use POST." }, 405);
      }
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload exceeds 16KB limit." }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const result = lintOAuthDiscovery(body?.snapshot ?? body);
      return jsonResponse(result, result.status);
    }
    return jsonResponse({ ok: false, error: "Not found." }, 404);
  }
};
export {
  worker_default as default
};
