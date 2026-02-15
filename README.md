# authz-hunter

A deterministic endpoint scoring tool for authorized bug-bounty testing. Ingests Burp Suite XML exports, extracts security-relevant features from each endpoint, and ranks them by likelihood of authorization and access control vulnerabilities.

Built to answer one question: **which endpoints should I test first?**

## What it does

1. Parses Burp Suite XML exports and filters to in-scope hosts
2. Normalizes requests and infers path templates (`/users/123` -> `/users/{id}`)
3. Groups requests into deduplicated endpoints
4. Extracts security signals from each endpoint
5. Scores and ranks endpoints using a weighted rubric
6. Generates structured prompts for Claude-assisted analysis

## Scoring rubric

Each endpoint is scored 0-100 based on these signals:

| Signal | Points | What it means |
|--------|--------|---------------|
| object_reference_present | 30 | Path or query contains an object ID (IDOR indicator) |
| state_changing | 20 | Uses POST, PUT, PATCH, or DELETE |
| likely_requires_auth | 15 | Returned 401 or 403 |
| has_auth_header | 10 | Request included an Authorization header |
| reflection_candidate | 10 | Query param value reflected in response body |
| multiple_roles_seen | 10 | Different users/roles access the same endpoint |
| sets_cookies | 5 | Response includes Set-Cookie header |

Penalties are applied to reduce noise:
- Static assets (CDN, .css, .js, images): -30
- Platform plumbing (ServiceNow /api/now/, /angular.do): -15

Severity bands: critical (90+), high (75+), medium (50+), low (25+), info (<25).

## Install

Requires Python 3.11+.

```
git clone https://github.com/thefizzyfish/authz-hunter.git
cd authz-hunter
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Usage

### Full pipeline

Run the entire pipeline from a Burp XML export:

```
authz-hunter run-burp \
  --program examples/program.yaml \
  --burp export.xml \
  --out-dir runs/my-run
```

This produces:
- `parsed_burp.jsonl` -- raw parsed requests
- `normalized_requests.jsonl` -- normalized with path templates
- `endpoint_inventory.json` -- deduplicated endpoints
- `features.json` -- extracted feature signals
- `scored_candidates.json` -- ranked candidates

### Generate Claude analysis prompt

```
authz-hunter claude-analyze \
  --program examples/program.yaml \
  --candidates runs/my-run/scored_candidates.json \
  --inventory runs/my-run/endpoint_inventory.json \
  --out analysis.md
```

### Diff two runs

Compare endpoint inventories and score changes between runs:

```
authz-hunter diff-runs \
  --a runs/run1 \
  --b runs/run2 \
  --out diff.md
```

## Program config

Define your target scope in a YAML file:

```yaml
program:
  name: Example Bug Bounty
scope:
  allow:
    - "*.example.com"
    - "example.com"
  deny:
    - "admin.example.com"
limits:
  rps: 10
  concurrency: 5
actions:
  allowed: [read, write]
  denied: [destructive]
```

## Tests

```
pytest tests/ -v
```

## License

MIT
