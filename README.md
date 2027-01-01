<div align="center">

# Patchwatch

**Security review for AI-written code: scans every pull request, tracks each finding to a fix, with single sign-on and managed secrets.**

<p><a href="https://csjony.github.io/patchwatch/"><img alt="Dashboard demo" src="https://img.shields.io/badge/Dashboard-see%20it%20run-1e293b?style=for-the-badge"></a></p>

<p><a href="https://github.com/csjony/patchwatch/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/csjony/patchwatch/actions/workflows/ci.yml/badge.svg"></a>
<a href="https://github.com/csjony/patchwatch/actions/workflows/pages.yml"><img alt="Demo site build" src="https://github.com/csjony/patchwatch/actions/workflows/pages.yml/badge.svg"></a><br>
<img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white">
<img alt="Semgrep" src="https://img.shields.io/badge/Semgrep-1B2A3A?style=flat-square">
<img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white">
<img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white">
<img alt="OpenID Connect" src="https://img.shields.io/badge/OpenID%20Connect-F78C40?style=flat-square&logo=openid&logoColor=white">
<img alt="Vault" src="https://img.shields.io/badge/Vault-000000?style=flat-square&logo=vault&logoColor=white">
<img alt="SARIF" src="https://img.shields.io/badge/SARIF-555555?style=flat-square">
<img alt="license MIT" src="https://img.shields.io/badge/license%20MIT-64748b?style=flat-square"></p>

</div>

> Portfolio project, built with AI-assisted engineering. The sample app it scans is deliberately insecure, and its people and credentials are made up.

![Patchwatch walkthrough: findings with their code and advisories, a reopened finding, the phone layout, the scans, the pull request check and an accepted risk](docs/walkthrough.gif)

Code assistants write working code quickly, and they repeat the same security mistakes: SQL built from strings, routes with no authentication, secrets pasted into source, package names that don't exist, JWTs decoded without checking the signature. Patchwatch looks for those, and then does what a one-off scanner doesn't: it follows each finding across commits until it's fixed, gives it a deadline by severity, and lets a reviewer accept a risk until a date or dismiss a false positive, always with a reason that stays in the history.

The [dashboard demo](https://csjony.github.io/patchwatch/) is built by CI from three real scans of a made-up notes app: the assistant's first version (36 findings), a developer's fixes (27 fixed, one false positive dismissed, one risk accepted), and a later change where the assistant adds search, with one new problem and one fixed problem back. 38 findings in all, 26 of them fixed.

## For reviewers

**What it shows, in 30 seconds**

- Application security as an engineering system, not a report: findings are matched across commits by a fingerprint that survives line moves, so "fixed", "reopened" and "overdue" mean something.
- Checks aimed at AI-written code: invented package names checked against PyPI and npm (the slopsquatting risk), write routes that never check who is calling, and "TODO: add auth" notes that shipped.
- Single sign-on with OpenID Connect and PKCE, roles from the provider's groups, and server secrets that are only ever named by reference (file, Vault, AWS Secrets Manager), rotated without a restart and redacted from logs.
- A pull-request gate that fails only on what the change introduced, with SARIF so findings show on the changed lines.
- A gate that fails closed: if a scanner crashes or a registry doesn't answer, the check stops instead of passing, and the server keeps that scanner's findings open instead of calling them fixed.
- Noise kept down: known vulnerabilities from OSV.dev are grouped per package into one finding with the single upgrade that fixes them all, and the same flaw listed twice (GHSA and PYSEC) is counted once.

**Code worth reading**

| File | Why |
| --- | --- |
| [`src/patchwatch/store.py`](src/patchwatch/store.py) | The finding lifecycle: new, fixed, reopened, accepted until a date, false positive, with an event history; uploads for one project take turns on a row lock |
| [`src/patchwatch/scanners/ai.py`](src/patchwatch/scanners/ai.py) | AST checks for undeclared imports, unauthenticated write routes and unfinished security work |
| [`src/patchwatch/scanners/deps.py`](src/patchwatch/scanners/deps.py) | Packages that don't exist or are brand new, and known vulnerabilities from OSV.dev, lockfiles included |
| [`rules/python.yml`](rules/python.yml) | The Semgrep rules, each with a CWE and a concrete fix |
| [`src/patchwatch/secret_store.py`](src/patchwatch/secret_store.py) | Secrets by reference, refresh for rotation, and redaction in every log line of the process |
| [`src/patchwatch/auth.py`](src/patchwatch/auth.py) | OIDC sign-in, roles from groups, who may read at all, constant-time upload tokens |
| [`tests/test_sign_in.py`](tests/test_sign_in.py) | The whole sign-in against a small OpenID provider, including forged, expired and replayed tokens |
| [`action.yml`](action.yml) | The GitHub Action: baseline from the target branch, gate, SARIF upload |

## What it checks

| Scanner | Finds | How |
| --- | --- | --- |
| Code rules | SQL injection, command injection, path traversal, unsafe deserialisation, TLS checks off, unchecked JWTs, predictable tokens, weak password hashing, permissive CORS, XSS through `innerHTML` (Python, JavaScript and TypeScript) | Semgrep with Patchwatch's own rules in [`rules/`](rules) |
| AI checks | Imports no dependency file declares, `POST`/`PUT`/`PATCH`/`DELETE` routes with no auth dependency, guarded router or check in the body, "TODO: add auth" and "in production you should" notes, swallowed exceptions, debug mode | Python's AST, plus comment patterns for any language |
| Secrets | AWS, GitHub, Stripe and Slack tokens, private keys, signed JWTs, passwords in connection URLs, high-entropy values assigned to names like `secret` | Known formats plus Shannon entropy; placeholders are ignored and found values are stored masked |
| Dependencies | Packages that don't exist on PyPI or npm, packages first published in the last 30 days, exact versions with known vulnerabilities, from pins and from `package-lock.json`, `uv.lock` and `poetry.lock` | The registries' JSON APIs and OSV.dev; names from git, workspaces or a private index are never sent to them |

Each finding has a severity, a CWE or CVE reference, the line of code and a specific fix. Deadlines by severity: critical 3 days, high 14, medium 45, low 90.

## Use it

On pull requests, as a GitHub Action:

```yaml
# .github/workflows/security.yml
on: pull_request
permissions: { contents: read, security-events: write }
jobs:
  patchwatch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: csjony/patchwatch@main
        with:
          fail-on: high
```

On the command line:

```bash
pip install "patchwatch[scan] @ git+https://github.com/csjony/patchwatch"
patchwatch scan . --format table                        # read it
patchwatch scan . --format sarif --out patchwatch.sarif  # for code scanning
patchwatch scan . --baseline main.json --fail-on high   # fail only on new findings
```

With the server, to track findings over time:

```bash
docker build -t patchwatch .
docker run -p 8000:8000 \
  -e PATCHWATCH_DATABASE_URL=postgresql+psycopg://patchwatch@db/patchwatch \
  -e PATCHWATCH_PUBLIC_URL=https://patchwatch.example.com \
  -e PATCHWATCH_OIDC_ISSUER=https://login.example.com \
  -e PATCHWATCH_OIDC_CLIENT_ID=patchwatch \
  -e PATCHWATCH_OIDC_CLIENT_SECRET=file:/run/secrets/oidc \
  -e PATCHWATCH_SESSION_KEY=file:/run/secrets/session \
  -e PATCHWATCH_UPLOAD_TOKEN=vault:secret/data/patchwatch#upload \
  -e PATCHWATCH_REVIEWER_GROUPS=appsec -e PATCHWATCH_ADMIN_GROUPS=security-admins \
  -e PATCHWATCH_VIEWER_GROUPS=engineering \
  patchwatch
# then from CI:
patchwatch scan . --format json --out scan.json --fail-on never
PATCHWATCH_TOKEN=... patchwatch upload scan.json --server https://patchwatch.example.com --project api --commit "$GITHUB_SHA"
```

The upload answers with what's new, fixed and reopened, and exits non-zero if the change added anything at the threshold. Upload from the main branch: a project follows one line of history, and pull requests have the action's baseline.

`patchwatch scan` exits with 0 when it passes, 1 when there are new findings at the threshold, and 3 when a scanner couldn't finish (`--allow-skipped` turns that into a warning).

## Security decisions

- **Secrets are references, not values.** `PATCHWATCH_*` secret settings must be `env:`, `file:`, `vault:` or `aws:`; a plain value stops the server at start-up. Values are cached for five minutes so rotation needs no restart, and any value the process has read is replaced in every log line, whichever library writes it, tracebacks included.
- **Sign-in is delegated.** Patchwatch stores no passwords. OIDC with PKCE, sessions in signed cookies (`SameSite=Lax`, `Secure`, 8 hours), roles from the provider's `groups` claim, so access is managed where the rest of the company's is.
- **Signed in isn't the same as allowed in.** Reading can be limited to groups or verified email domains, and with a provider anyone can have an account at (Google, Microsoft's common endpoint) the server won't start until it is.
- **Every decision has a name and a reason.** Accepting a risk needs an end date; when it passes, or when the finding gets worse, it's open again. A fixed finding can't be dismissed.
- **CI uploads use a separate token**, compared in constant time, that can only add scans. Uploads are checked field by field before anything is stored.
- **Found secrets are never stored in full**, only their first four characters and length, and every other credential on the same line is masked too.
- **The scanned code is untrusted.** Links aren't followed out of the folder, and the dashboard's content security policy runs only its own scripts.

## Tests

```bash
pip install -e ".[scan,dev]"
pytest -q && ruff check . && mypy
```

The tests cover each scanner (the Semgrep rules run against the sample app), fingerprints, the lifecycle including expiring risk acceptance and scanners that didn't finish, the API's roles and upload token, sign-in with real signed tokens (and forged, expired and replayed ones), secret references with Vault and rotation, log redaction, SARIF and the baseline gate. CI runs them on Python 3.11 to 3.13, runs the store and API against PostgreSQL with eight uploads at the same moment, runs the GitHub Action on the sample app and checks it fails, and builds and starts the Docker image.

## Layout

```
src/patchwatch/
  scanners/      semgrep.py, ai.py, secrets.py, deps.py
  scan.py        runs the scanners and merges their findings
  store.py       finding lifecycle and history (SQLite or PostgreSQL)
  api.py         dashboard, triage and scan uploads (FastAPI)
  auth.py        OIDC single sign-on and roles
  secret_store.py  secrets by reference, refresh and redaction
  sarif.py       SARIF 2.1.0 for GitHub code scanning
  web/           the dashboard
rules/           Semgrep rules
examples/        the deliberately insecure sample app and the two later changes
demo/build.py    the three scans behind the demo site
action.yml       the GitHub Action
```

## What I'd add next

- Comments on the pull request with the new findings, as well as code scanning
- Taint tracking across files for the injection rules (Semgrep Pro or CodeQL)
- Owners per path from `CODEOWNERS`, with deadline reminders to them
- SCIM so users and groups follow the identity provider without a sign-in first
