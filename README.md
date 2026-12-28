# agent-lint — Agent-Ready Endpoint Linter

**Live App & API:** [https://app-agent-lint.sorcora.com](https://app-agent-lint.sorcora.com)

Fail-closed linter for `/llms.txt`, `/SKILL.md`, and `/openapi.json` with prompt-injection hygiene, token estimates, and SSRF protection.

## ⚡ 10-Second GitHub Action CI Gate
Drop this into `.github/workflows/agent-lint.yml` to automatically verify agent discoverability and prompt hygiene on every preview or production release:

```yaml
name: Agent Discovery Audit
on: [push, pull_request]

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: TheMoonlightLabs/agent-lint@master
        with:
          url: 'https://my-app.sorcora.com'
          min-score: '70'
```

## Public API Usage
```bash
# JSON audit
curl -sS "https://app-agent-lint.sorcora.com/api/lint?url=https://press.sorcora.com" | jq .
```

## Running Unit Tests Locally
```bash
node --test test/linter.test.mjs
```
