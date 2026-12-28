import {
  validatePublicUrl,
  analyzeLlmsTxt,
  analyzeSkillMd,
  analyzeOpenApi,
  computeScore,
  lintMcpTools,
  diffMcpSnapshots,
  lintOAuthDiscovery,
} from "./linter.mjs";

const MAX_BODY_BYTES = 16384;
const FETCH_TIMEOUT_MS = 8000;
const MAX_FETCH_BYTES = 524288;

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type",
    },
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
      headers: { "user-agent": "agent-lint/0.1 (+https://github.com/TheMoonlightLabs/agent-lint)" },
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
    boundedFetch(`${origin}/openapi.json`),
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
        openapi_json: openapi,
      },
      checked_at: new Date().toISOString(),
    },
  };
}

const SKILL_MD = `# agent-lint — Agent-Ready Endpoint Linter

Audit any public URL's \`/llms.txt\`, \`/SKILL.md\`, and \`/openapi.json\` for schema validity, token bloat, and prompt-injection hygiene.

## Endpoints
- \`GET /health\` — liveness check
- \`GET /openapi.json\` — OpenAPI 3.1 schema
- \`GET /api/lint?url=https://example.com\` — lint a public origin
- \`POST /api/lint\` with \`{"url":"https://example.com"}\` — lint a public origin
`;

const OPENAPI_JSON = {
  openapi: "3.1.0",
  info: {
    title: "agent-lint",
    version: "0.1.0",
    description: "Fail-closed linter for /llms.txt, /SKILL.md, and /openapi.json with prompt-injection hygiene.",
  },
  paths: {
    "/health": { get: { summary: "Health check", responses: { 200: { description: "OK" } } } },
    "/api/lint": {
      get: {
        summary: "Lint a public origin",
        parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
        responses: { 200: { description: "Lint report" }, 400: { description: "Invalid or private URL" } },
      },
      post: {
        summary: "Lint a public origin",
        requestBody: {
          required: true,
          content: { "application/json": { schema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] } } },
        },
        responses: { 200: { description: "Lint report" }, 400: { description: "Invalid JSON or URL" }, 413: { description: "Payload too large" } },
      },
    },
  },
};

const HTML_UI = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>agent-lint — Agent-Ready Endpoint Linter</title>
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
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type",
        },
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
  },
};
