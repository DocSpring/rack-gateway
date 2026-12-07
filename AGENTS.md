# Rack Gateway - Technical Details

IMPORTANT: Read [docs/CONVOX_REFERENCE.md](docs/CONVOX_REFERENCE.md) and [README.md](README.md) first for context on how Convox actually works and current project status.

Notes about the racks this checkout deploys to (hostnames, database access) live in a gitignored `AGENTS.local.md`,
imported here when it exists: @AGENTS.local.md

## 🚨 MISSION-CRITICAL AUTHENTICATION GATEWAY

**This is production infrastructure that controls access to sensitive systems.**

- **Purpose**: SOC 2 compliant authentication/authorization gateway for production infrastructure
- **Stakes**: Million-dollar fines, regulatory compliance, protection of sensitive data
- **Audit**: Will undergo professional security audit and penetration testing
- **Standards**: Zero compromises on code quality, testing, or security

## 🔒 NON-NEGOTIABLE QUALITY STANDARDS

### 1. File Length Limits - STRICTLY ENFORCED

- **Maximum 500 lines per Go code file** - no exceptions
- **Maximum 1000 lines per Go test file** - no exceptions
- **Maximum 500 lines per TypeScript/TSX code file** - no exceptions
- **Maximum 1000 lines per TypeScript test file** - no exceptions
- If a file approaches these limits, **refactor immediately** or split tests into multiple files
- Break large files into smaller, focused modules
- Enforced by `task file-length` in CI and pre-commit hooks

### 2. Function Length Limits - STRICTLY ENFORCED

- **Maximum 100 lines per function** (Go)
- **Maximum 50 statements per function** (Go)
- **Maximum cognitive complexity of 15** (Go)
- Enforced by golangci-lint (`funlen`, `gocognit`, `gocyclo`)

### 3. Code Duplication - ZERO TOLERANCE

- **Zero code duplication allowed** in production code
- Threshold: 10 lines or 50 tokens (enforced by jscpd)
- Enforced in CI and pre-commit hooks
- Extract common code immediately when duplication is detected
- Test files may have some duplication (excluded from jscpd)

### 4. Linting - ALL RULES ENABLED

**Go (golangci-lint v2):**

- **Comprehensive linter set** - 20+ linters enabled
- **Line length: 120 characters maximum**
- **NO `//nolint` comments** - fix the code, don't suppress warnings. The one exception: `//nolint:lll` on a struct
  whose tag lines gofmt aligns past 120 characters (gofmt rejoins any break), at the end of the line or as a
  directive on the type.
- **gosec exceptions name the rule and give the reason:** `// #nosec G402 -- racks have no public CA chain`, on the
  statement or the line before it. Never a bare `#nosec` or `//nolint:gosec`. Use one only when the code is right
  and gosec can't see why (pinned self-signed rack certificates, `unsafe` access the Convox CLI needs), never to
  skip work. Reviewers check each one
- `nolintlint` reports unused or non-specific `//nolint` directives, and `task go:lint` runs
  `scripts/check_go_nolint.sh`, which fails on any other `//nolint` or a `#nosec` without a rule and reason
- **NO disabling linting rules** - if code doesn't pass, refactor it
- Forbidden patterns:
  - `panic` - use error returns
  - `fmt.Print*` (except in CLI output) - use proper logging
  - `time.Sleep` - use context with timeout

**Web (Biome):**

- Biome lints and formats the web app and mock-oauth (Ultracite's preset, `web/biome.json`), the docs site formats
  with it, and the pre-commit hook applies its fixes. It stays rather than moving to oxlint and oxfmt: those are for
  projects with no JavaScript linter yet or an old ESLint, and switching would trade one fast Rust linter for another
  at the cost of rule churn and a reformat of every file
- Biome formats code, not Markdown or YAML: each `biome.json` excludes them (`!!**/*.md`, `!!**/*.{yml,yaml}`).
  Ultracite's preset includes every file and turns on Biome's Markdown formatter, which would reflow the AGENTS.md
  files and Taskfiles on every `biome check --write`
- **NO `// biome-ignore` comments allowed** - zero tolerance
- Fix the code, don't suppress the linter
- Enforced by `task web:check-ignores` in CI and pre-commit hooks

### 5. Git Hooks - ALWAYS ENFORCED

**NEVER bypass git hooks:**

- ❌ **NEVER use `git commit --no-verify`** - no exceptions
- ❌ **NEVER use `git push --no-verify`** - no exceptions

**Pre-commit hooks enforce:**

- Code formatting: the hook formats the staged files and stages the result (Go with `scripts/format_go.sh`: gofmt -s,
  goimports, gofumpt; web and mock-oauth with `biome check --write`). CI has no format check, so formatting never
  fails a build: `task go:format` or `task lint:fix` formats everything
- Linting with auto-fix
- Spelling: typos fixes the misspellings it's sure of (`typos --write-changes`) and stages the result
- Module tidying (`task go:mod:tidy`, `bun install`)
- Code duplication check (`task duplication`)
- File length check (`task file-length`)
- Zero biome-ignore comments (`task web:check-ignores`)
- Go lint suppressions limited to `//nolint:lll` and `#nosec Gxxx -- reason` (`scripts/check_go_nolint.sh`)
- No secrets in what the commit adds (Betterleaks, when it's installed: `mise install`)

**There is no pre-push hook, and no hook runs the Go, web or E2E test suites.** The full suite (lint, Go unit and integration tests, web
tests, web and CLI E2E, builds) is too slow to run locally on every push. CI runs it on GitHub for every push, and
`main` only takes PRs with green CI.

### 6. Security Scanning

**Required security checks:**

- `govulncheck` - Check for known Go vulnerabilities
- `shellcheck` - Validate all shell scripts
- `task sec:js` - `bun audit` of the web, docs and mock OAuth packages; fails on any high or critical advisory
- `task lint:secrets` - Betterleaks scans every commit in the history for secrets (the pre-commit hook scans what a
  commit adds). An exception goes in `.betterleaks.toml` as the exact value, with what it is: a placeholder or a
  test-only key, never a real secret. A real secret that reaches a commit gets rotated, then taken out of git
- `task lint:actions` - actionlint and zizmor's security audits of the GitHub Actions workflows. Every checkout sets
  `persist-credentials: false` (no job pushes). An exception names its audit and gives the reason, inline
  (`# zizmor: ignore[<audit>]`) or in `.github/zizmor.yml`

CI runs all five on every push. The nightly Security Scan workflow (`.github/workflows/security-scan.yml`) runs
`govulncheck` and the JavaScript audit again, and scans the published Docker image with Trivy, so new advisories
show up when nobody pushes. Fix a failing scan by upgrading the package (refresh its `bun.lock` entry if it's a
transitive dependency).

### Upgrading Dependencies

Only take versions published at least 7 days ago, in every ecosystem: Go modules, bun packages, GitHub Actions,
Docker base images and the pinned tools (Go, Node, Bun, golangci-lint, Task, Trivy, the Convox CLI). A compromised or
broken release is usually caught and pulled within days. Dependabot has a matching `cooldown`. A security fix is the
exception: take the fixed version straight away.

- Check the publish date before you pick a version (npm registry `time`, `proxy.golang.org/<module>/@v/<version>.info`,
  GitHub release dates, Docker Hub tag dates). `bun install` keeps any version already in `bun.lock`, so regenerate a
  lockfile from scratch when you need every transitive package re-resolved.
- Dependabot's `cooldown` covers only the package it bumps, not the packages that one pulls in, so check those too:
  a jsdom bump resolved an undici released three days earlier. Each bun project's `bunfig.toml` sets
  `minimumReleaseAge` to 7 days, which makes Bun skip newer versions whenever it resolves one; it doesn't touch
  versions already in `bun.lock`. To take a security fix sooner, add the package to `minimumReleaseAgeExcludes` and
  say why.
- The CLI embeds the Convox CLI (`github.com/convox/convox/pkg/cli`), which pulls in Kubernetes and cloud provider
  SDKs. `go get -u ./...` moves them past what Convox's code compiles against, so upgrade the other modules one by
  one. The `k8s.io/*` modules move together, with a matching `sigs.k8s.io/controller-runtime` (Kubernetes 0.36 needs
  controller-runtime 0.24). Keep the Azure SDKs and `github.com/prometheus/client_golang` where Convox has them
  (client_golang 1.25 changed `Query`'s results, which breaks Convox's build, so `github.com/sigstore/sigstore-go`
  stays on 1.3 until Convox moves: 1.4 needs client_golang 1.25). Raise Kubernetes past Convox's own requirement only
  for a security fix (keda 2.20 needs 0.36). Dependabot ignores all of these (`.github/dependabot.yml`): upgrade them
  by hand, with Convox.
- Pin `github.com/convox/convox` to a Convox release tag (`go get github.com/convox/convox@3.25.10`) and keep it on the
  same release as the Convox CLI in `.github/actions/install-convox`.
- A new Convox release can call rack API routes the gateway doesn't forward: the gateway answers those with 404 and
  audits a denial. Diff the rack endpoints in Convox's `sdk/methods.go` between the two releases, and route
  (`internal/gateway/rbac/http_routes.go`) any that everyday commands call, such as the budget read behind `ps`. The
  mock rack (`cmd/mock-convox`) has to answer the same way a real rack does, or the CLI E2E tests miss it. Don't
  route a new Convox command's own endpoints: they stay refused until someone asks for the command. A request the
  CLI makes for itself on every command and gets by without on a 404 (like the Console session GET before each
  websocket) goes in `isRoutineConvoxCLIRequest` instead, so it isn't audited as a denial.

### 7. DeepSource Static Analysis

DeepSource runs additional static analysis in CI. Key points:

- **DeepSource uses ESLint configuration** for JavaScript/TypeScript analysis
- We use **Biome for local linting**, but maintain `web/.eslintrc.json` for DeepSource
- **To disable a DeepSource JS rule**, add it to `web/.eslintrc.json` rules (not `.deepsource.toml`)
- Example: `"react/jsx-no-bind": "off"` disables the arrow-functions-in-JSX-props rule
- The `react/jsx-no-bind` rule is intentionally disabled - it's outdated advice for modern React

## 🌐 PUBLIC REPOSITORY

This repository is public on purpose:

- **It's open-source software.** Anyone running Convox racks can use it. It just hasn't been promoted much yet.
- **CI depends on it.** GitHub-hosted runners are free for public repos and twice the size: 4 vCPU / 16 GB, vs
  2 vCPU / 7 GB with billed minutes for private repos. When the repo was briefly private, CI took about twice as
  long and the runner killed `govulncheck`.

Treat everything here as public. Issues, PRs, commit messages and code describe the product only. Nothing about a
particular company's racks, infrastructure, customers, people or internal processes belongs here; that goes in the
deploying team's own tracker. Deployment notes go in `AGENTS.local.md` and local deployment config in `reference/`;
both are gitignored and must stay out of git. Don't create a `CLAUDE.local.md`: Claude Code would load it instead of
`AGENTS.md`.

## 🚨 PROJECT PHILOSOPHY - READ THIS FIRST

**Rack Gateway is pre-1.0 and has live deployments.** The code still moves fast, but released versions run against
real databases.

- **NO legacy code support** - We delete old code, we don't maintain it
- **NO backwards-compatibility shims** - Change an API, CLI flag or setting when it makes things better, and update
  every caller, test and doc in the same change
- **Database changes are forward-only** - Add a new migration. Never edit or delete a migration that shipped in a
  `v*` release: deployed databases have already run it. The release still serving keeps running while `migrate`
  applies the next one's migrations, so a migration only adds (tables, columns that are nullable or have a default,
  indexes, functions); drop, rename or tighten in a later release, once nothing running uses the old shape.
  `task lint:migrations` checks both (see "Before Pushing")
- **NO "for compatibility" code** - Especially not for tests

**When tests fail after a refactor:**

- ✅ **CORRECT**: Update the tests to match the new code
- ❌ **WRONG**: Add compatibility shims to make old tests pass

**When code needs to change:**

- ✅ **CORRECT**: Delete the old code, write the new code, update everything that breaks
- ❌ **WRONG**: Keep the old code around "just in case" or "for backward compatibility"

This project moves fast and breaks things. That's intentional. If you find yourself writing "backward compatibility" or "legacy support" code, **STOP** - you're doing it wrong.

## Documentation Structure

This file contains high-level architecture and task commands. Component-specific details are in:

- **`web/AGENTS.md`** - Web frontend (React, Vite, Playwright testing, CSP)
- **`internal/gateway/AGENTS.md`** - Gateway API server (Go, auth, RBAC, proxy)
- **`internal/cli/AGENTS.md`** - CLI client (multi-rack, OAuth flow)
- **`mock-oauth/AGENTS.md`** - Mock OAuth server for testing
- **`docs/src/content/docs/`** - The documentation site (configuration, deployment, operations, security); `docs/CONVOX_REFERENCE.md` explains Convox

## 🔌 PORT CONFIGURATION - SINGLE SOURCE OF TRUTH

**All development ports are defined in `mise.toml`. NEVER hardcode ports elsewhere.**

| Service          | Port | Environment Variable | Description              |
| ---------------- | ---- | -------------------- | ------------------------ |
| **Gateway API**  | 8447 | `GATEWAY_PORT`       | Main API server          |
| **Web Frontend** | 5223 | `WEB_PORT`           | Vite dev server          |
| **Mock OAuth**   | 3345 | `MOCK_OAUTH_PORT`    | Mock Google OAuth server |
| **Mock Convox**  | 5443 | `MOCK_CONVOX_PORT`   | Mock Convox API server   |
| **Postgres**     | 55432 | `POSTGRES_PORT`     | Dev/test Postgres (Docker). Set it in the environment where 55432 is taken |

**URLs in Development:**

- Gateway API: `http://localhost:8447`
- Web UI: `http://localhost:5223`
- Mock OAuth: `http://localhost:3345`
- Mock Convox API: `http://localhost:5443`

**Configuration References:**

- `mise.toml` - Defines all port environment variables
- `web/vite.config.ts` - Uses `process.env.GATEWAY_PORT` for proxy
- `Procfile.dev` - Uses `$MOCK_OAUTH_PORT` and `$MOCK_CONVOX_PORT`
- [docs/src/content/docs/configuration/environment-variables.mdx](docs/src/content/docs/configuration/environment-variables.mdx) - Full list of environment variables

## 🛠 Task Runner Overview

**Taskfile Structure:**

- `Taskfile.yml` - Root taskfile that includes all others
- `taskfiles/Taskfile.go.yml` - Go-specific tasks (build, test, lint, e2e)
- `web/Taskfile.yml` - Web frontend tasks (build, test, lint, e2e), included as `web:`
- `taskfiles/Taskfile.db.yml` - Database tasks (migrate, reset)
- `taskfiles/Taskfile.docker.yml` - Docker orchestration tasks
- `taskfiles/docker-stack.yml` - Shared Docker stack helpers
- `mock-oauth/Taskfile.yml` - Mock OAuth server tasks

**Key Workflows:**

- `task ci` → runs `lint`, `generate:test`, and `build`, guaranteeing every codegen step, linter, unit test, and build artifact stays in sync.
- `task generate` (and any task that depends on it) runs `task go:generate` followed by `task web:generate`; this regenerates the OpenAPI spec, TypeScript models, API client, and other autogenerated files automatically.
- Every lint/test/build task fan outs through `task go:generate` and `task web:generate` first; the Task runner caches them on the relevant sources, so schema/type regeneration happens automatically and only when inputs change.
- Docker orchestration is surfaced through `task docker:*` helpers; use these instead of invoking `docker compose` directly (they coordinate dev vs preview stacks, readiness checks, and migrations).
- Database tasks in `Taskfile.db.yml` handle migrations and resets for dev/test databases.
- The mock OAuth service has its own Taskfile; use `task mock-oauth:*` commands (e.g., `task mock-oauth:lint`) when you need to touch that package.

## 🔍 DEBUGGING CI FAILURES

When GitHub Actions CI fails, use these commands to fetch and analyze logs locally:

```bash
# Wait for the CI run to complete
wait-for-github-actions

# If there's a failure, fetch the logs
fetch-github-actions-logs

# Search for errors in the downloaded logs
rg -i 'error|fail' tmp/ci-logs

# View a specific failing job's log
less tmp/ci-logs/<run-id>_<job-name>.log
```

The `fetch-github-actions-logs` script downloads logs for all failing jobs to `tmp/ci-logs/` where you can analyze them with `rg`, `grep`, or any text tools. The `tmp/` directory is gitignored.

**Workflow:**

1. Push changes and run `wait-for-github-actions` to monitor the CI run
2. If CI fails, run `fetch-github-actions-logs` to download failure logs
3. Use `rg` to search for the actual error messages
4. Fix the issues and repeat

## 🌳 AST-GREP - Code Search and Extraction

`ast-grep` is a structural code search tool that understands Go syntax via AST (Abstract Syntax Tree) matching.

### Three-Step Refactoring Technique

The pattern is simple and repeatable:

1. **Extract functions with ast-grep scripts** - Use exact function signatures to reliably extract code
2. **Fix imports automatically** - Run `goimports -w .` to add/remove imports
3. **Verify compilation** - Run `go build` to catch any issues

This approach is dramatically faster than manual refactoring and much more reliable.

#### Real-World Example: Breaking Down admin.go

**Step 1: Analyze the File Structure**

First, identify logical groupings by listing all methods:

```bash
ast-grep --pattern 'func (h *AdminHandler) $NAME($$) $$' internal/gateway/handlers/admin.go \
  --json=compact | jq -r '.[].text' | grep -E '^func \(h \*AdminHandler\)' | \
  sed 's/func (h \*AdminHandler) //' | sed 's/(.*//' | sort
```

This reveals clear categories like User Management, API Tokens, Sessions, Settings, and Audit Logging.

**Step 2: Run Extraction Scripts**

Example for user management:

```bash
#!/bin/bash
set -e
output="internal/gateway/handlers/admin_users.go"

cat > "$output" << 'EOF'
package handlers

import (
    "github.com/gin-gonic/gin"
)

EOF

for func in "ListUsers" "GetUser" "CreateUser" "notifyUserCreated" \
            "DeleteUser" "UpdateUserProfile" "UpdateUserRoles" \
            "LockUser" "UnlockUser"; do
  ast-grep --pattern "func (h *AdminHandler) $func(\$\$\$) \$\$\$" \
    internal/gateway/handlers/admin.go --json=compact | \
    jq -r '.[0].text' >> "$output"
  echo -e "\n" >> "$output"
done
```

**Tips:**

- Use exact names for reliability
- Use `$$` wildcards for params and bodies
- Keep imports minimal - let goimports handle them

**Step 3: Extract the Core Struct**

Extract the core struct and constructor into a lean core file, then let goimports fix the imports across all files.

**Step 4: Verify Everything**

Run all scripts, fix imports, and verify with:

```bash
goimports -w .
go build ./...
```

Any missing types or constants can then be added back manually.

#### Why This Works

- ✅ Extracts complete function bodies with all comments and formatting
- ✅ Works for functions of any size (even 200+ line functions)
- ✅ Preserves exact code structure
- ✅ goimports automatically fixes imports
- ✅ Can extract multiple functions to one file in a single script
- ✅ Uses jq to parse JSON output cleanly
- ✅ Repeatable process for any large file

### Key Learnings

**1. File Extension Matters**

- ast-grep ONLY processes `.go` files by default
- Files with `.bak` or other extensions are ignored
- Use `--no-ignore hidden` flag OR copy to a `.go` file first

**2. Pattern Syntax**

- `$VAR` - matches a single AST node (like `$FUNC`, `$TYPE`)
- `$$` - matches zero or more AST nodes (parameters, statements, etc.)
- Meta variables must be UPPERCASE: `$FUNC` ✅, `$func` ❌

**3. Limitations**

- `$$` CANNOT be used in return type positions - causes parse errors
- Pattern must be valid Go code that tree-sitter can parse
- For complex signatures, use concrete types instead of wildcards
- Struct extraction with `$$` doesn't work well - just copy the struct manually

**4. Working Examples**

```bash
# ✅ Extract a function with exact signature
ast-grep run -l go -p 'func (h *Handler) forwardRequest(w http.ResponseWriter, r *http.Request, rack config.RackConfig, path string, authUser *auth.AuthUser) (int, error)' internal/gateway/proxy/handler.go --json=compact | jq -r '.[0].text'

# ✅ Match function with concrete return type
ast-grep run -l go -p 'func (h *Handler) logAudit($R, $AL) error' -l go file.go

# ❌ FAILS - $$ in return type position
ast-grep run -l go -p 'func (h *Handler) $FUNC($$) $$ { $$ }' file.go
# Error: "Multiple AST nodes are detected"

# ❌ FAILS - .bak extension ignored
ast-grep run -l go -p 'package proxy' file.go.bak
# Returns nothing (file ignored)

# ✅ WORKS - proper .go extension
ast-grep run -l go -p 'package proxy' file.go
# file.go:1:package proxy
```

**5. Debug Mode**

Use `--debug-query=pattern` to see how ast-grep parses your pattern:

```bash
ast-grep run -p 'func (h *Handler) logAudit($$) $$' -l go --debug-query=pattern file.go
```

This shows the AST tree and reveals `ERROR` nodes where the pattern is malformed.

**6. Best Practices**

For extracting Go functions:

1. Know the exact signature (return types, parameter types)
2. Use specific types instead of `$$` for return values
3. Use `$$` ONLY for parameter lists and function bodies
4. Verify file has `.go` extension
5. Use `--json=compact | jq -r '.[0].text'` to get clean output
6. Always run `task go:imports` after extraction
7. For structs, just copy them manually - ast-grep struct extraction is unreliable

## ⚠️ QUALITY CHECKLIST - MUST PASS BEFORE MARKING TASKS COMPLETE

**NEVER mark a task as "completed" until CI is green on GitHub for the pushed commit:**

1. Run the focused checks for what you changed locally (see the preferred workflow below).
2. Push, then `wait-for-github-actions`. On failure, `fetch-github-actions-logs` and fix (see "Debugging CI Failures").

CI runs ALL linters, typechecks, unit and integration tests, builds, and E2E tests. `task ci` runs the same suite
locally (about 15 minutes); use it only when you need a full local run.

### 🔧 Build Requirements

**⛔ FORBIDDEN: Never use `go build` directly - creates unwanted binaries in root**

- If CI fails remotely, use `fetch-github-actions-logs` to download and analyze failure logs

### 🧪 Testing Rules for AI

**CRITICAL RULES - AI MUST FOLLOW:**

1. ❌ **NEVER run `task dev`** – that workflow wires up Overmind and long-lived services meant for humans only.
2. ✅ You **may** run targeted test tasks (`task go:test`, `task web:test`, `task web:e2e`, `task go:e2e`, etc.) whenever they help validate the change. Be mindful of runtime and resource usage, but there is no blanket prohibition.
3. ✅ `task lint:fix` (and other lint/format helpers) remain safe and encouraged.

**Preferred workflow:**

- Use `task go:test:unit` for Go unit tests (`task go:test` adds the integration tests against the built binaries).
- Use `task web:test` for web unit coverage.
- When an end-to-end scenario needs verification, run the focused command (for example `task web:e2e -- --grep "manage MFA"`).
- Push and let CI run the full suite.

**Debugging E2E Test Failures:**

When E2E tests fail and you're stuck, use these strategies:

1. **Focus on ONE test** - Use `--grep` to run a single test in isolation: `task web:e2e -- --grep "test name"`
2. **Add extensive debug logging** - Temporarily add console.log statements in the test code to trace execution flow
3. **Fast feedback loops when changing ONLY test files**:
   - If you've ONLY changed E2E test files (files in `web/e2e/*.spec.ts`), you can run Playwright directly without rebuilding Docker images
   - Run: `cd web && bunx playwright test e2e/your-test.spec.ts` (much faster than `task web:e2e`)
   - ⚠️ **CRITICAL**: This ONLY works for changes to test files themselves. If you modified ANY application code (TypeScript/TSX/Go), you MUST rebuild with `task web:e2e`
   - Examples of when you MUST rebuild:
     - Changed any React component (`.tsx`)
     - Changed any TypeScript module (`.ts`) in `web/src/`
     - Changed any Go code (`.go`)
     - Changed routing, API handlers, or any backend logic
   - When in doubt, rebuild with `task web:e2e`
4. **Use Playwright's debugging tools**:
   - Run with `--headed` to see the browser: `bunx playwright test --headed e2e/test.spec.ts`
   - Run with `--debug` to use Playwright Inspector (interactive debugging)
   - Check screenshots/videos in `test-results/` after failures
5. **Check browser console errors** - React errors and network failures are logged in the Playwright error output

**Two development modes:**

1. **Overmind dev mode (Procfile.dev)** - Used by `task dev`, runs locally with hot reload via air:

   - Gateway API: `http://localhost:8447`
   - Web UI: `http://localhost:5223`
   - Mock OAuth: `http://localhost:3345`
   - Mock Convox: `http://localhost:5443`
   - Database: Docker container (rack-gateway-postgres-1) on port 55432

2. **Docker dev mode** - Used by `task docker:up`, runs everything in Docker:
   - Gateway API: `http://localhost:8448` (docker profile uses different port)
   - Web UI: `http://localhost:5224`
   - Mock OAuth: `http://localhost:3346`
   - Mock Convox: `http://localhost:5444`
   - Database: Docker container (rack-gateway-postgres-1) on port 55432

Both modes, the preview stack and the E2E test stack run the gateway with `DEV_MODE` (and E2E with
`E2E_TEST_MODE`), so they build it with the `testbypass` Go build tag. Release images are built without it and
refuse to start while any test bypass is set. See "Test Bypasses" in `internal/gateway/AGENTS.md`.

**Health checks (Overmind mode):**

- `curl http://localhost:8447/api/v1/health` - Gateway health check passes
- `curl http://localhost:3345/health` - Mock OAuth health check passes
- `curl http://localhost:5443/health` - Mock Convox health check passes

### 🚀 Production Readiness

- `task docker` - Docker build command passes
- `task docker:release:smoke` - the release image (no test bypasses) boots with a production configuration (CI runs
  this as the `release-smoke` job)

**If ANY of these fail, the task is NOT complete. Fix all issues before marking done.**

> ⚠️ **Task Runner Caveat** > `task ci` streams a _lot_ of output and the CLI truncates earlier sections once buffers fill. If the command exits non-zero, assume something failed even if the tail end looks successful. Scroll back (or re-run with logging to a file) to find the first error—don’t treat a noisy, partially hidden failure as a pass.

When the aggregated output is overwhelming, break the workflow into focused passes before re-running `task ci`:

- `task lint:fix`
- `task go:test`
- `task web:test`
- `task go:e2e`
- `task web:e2e`

Only after every step above is green should you run `task ci` again as the final confirmation. If it still fails, rinse and repeat.

## Project Overview

This is an authentication and authorization proxy for self-hosted Convox racks. It sits between users and the Convox API, adding:

- Google Workspace OAuth authentication
- Role-based access control (RBAC)
- Complete audit logging with automatic secret redaction
- Deploy approval workflows for CI/CD

## Architecture Philosophy

**One Gateway Per Rack (Single-Tenant Design)**

Each gateway instance is deployed alongside a single Convox rack. The gateway is not a multi-tenant SaaS service - it's infrastructure that runs directly next to the Convox API it protects.

- **Gateway server**: Single-tenant, deployed per rack, proxies to exactly one Convox API
- **CLI client**: Multi-rack aware, can switch between multiple gateways using `--rack` flag
- **No remote rack management**: Each gateway only knows about its own rack
- **Future**: Will use SSM parameter store to fetch rack credentials directly from AWS

**Example deployment:**

```
Production Rack:
  Convox API (port 5443) <-> Gateway (port 8447)

Staging Rack:
  Convox API (port 5443) <-> Gateway (port 8447)

Developer CLI:
  ~/.config/rack-gateway/config.json stores:
    - production: https://gateway-prod.example.com (session token)
    - staging: https://gateway-staging.example.com (session token)
```

## Architecture

```
Developer Machine -> Gateway Server (per rack) -> Convox Rack API
                     |
                     v
                  Audit Logs -> CloudWatch

Flow:
1. Developer runs: rack-gateway apps --rack staging
2. CLI loads session token from ~/.config/rack-gateway/config.json
3. CLI sets RACK_URL with session token and calls real convox CLI
4. Request goes to Gateway API Server with session token auth
5. Gateway validates session token and checks RBAC permissions
6. Gateway proxies to THE Convox rack using actual token
7. Gateway logs request to CloudWatch
8. Response flows back through gateway to developer
```

## Key Implementation Details

See component-specific AGENTS.md files for detailed implementation information:

- `internal/gateway/AGENTS.md` - Auth, RBAC, proxy, audit logging
- `internal/cli/AGENTS.md` - CLI OAuth flow, multi-rack config
- `web/AGENTS.md` - React SPA, CSP, testing

## Configuration

**Environment Management**: This project uses `mise` for environment variable management, NOT .env files.

- `mise.toml` - Project-level configuration (checked into git)
- `mise.local.toml` - Local overrides (gitignored, create your own)
- `mise.local.toml.example` - Template for local configuration

See [docs/src/content/docs/configuration/environment-variables.mdx](docs/src/content/docs/configuration/environment-variables.mdx) for complete environment variable reference.

## Version Management and Deployment

**IMPORTANT: Deploying to production requires a new Docker image, which is only built when you push a `v*` git tag.**

**Single Source of Truth**: The project version is stored in `web/package.json`. `scripts/bump-version.sh` also pins
both `convox.yml` services to the matching immutable image tag (`docker.io/docspringcom/rack-gateway:vX.Y.Z`), so a
deploy never uses the mutable `:latest` tag.

**Who can release:** a repository ruleset only lets repo admins create, move or delete `v*` tags, and `main` requires
a PR with green CI (admins can bypass). The Release workflow only runs on `v*` tags; it has no manual trigger.

**Releasing a new version:**

1. Bump the version (updates `web/package.json`, `web/bun.lock` and the image tag in `convox.yml`):
   ```bash
   ./scripts/bump-version.sh patch  # or minor, major
   ```

2. Commit and push the version bump:
   ```bash
   git commit -am "chore: bump version to vX.Y.Z"
   git push origin main
   ```

3. Create and push the release tag (admins only):
   ```bash
   ./scripts/create-release-tags.sh
   git push origin vX.Y.Z
   ```

The Release workflow (`.github/workflows/release.yml`):
- Checks the tag matches `web/package.json` and waits for CI + E2E to pass on the tagged commit
- Builds the Docker image without any build cache and pushes it by digest, without a tag
- Builds the CLI archives with `scripts/build-cli-release.sh`, each on its own runner: `darwin-arm64` (with security
  key support: libfido2 linked statically from Homebrew), `linux-amd64` and `linux-arm64` (`nofido`). The script
  checks the binary's `build-info` reports the release version
- Publishes signed build provenance attestations for the image and each CLI archive
- Creates a draft GitHub release with each CLI archive, its checksum and its attestation bundle (`.sigstore.json`),
  and `scripts/install-release.sh` as `install.sh`. The install script and `rack-gateway update` download these, so
  keep the asset names (`rack-gateway-<os>-<arch>.tar.gz`, holding one `rack-gateway` binary) and the workflow's
  path (`.github/workflows/release.yml`, the signer identity the CLI checks) as they are
- Only then tags the image `:vX.Y.Z` and `:<short-sha>` (plus `:latest` when this is the highest stable version,
  whatever order releases finish in) and publishes the release. If that last job fails, re-run it: nothing public
  points at a release that didn't finish

**Deployment to Convox:** once the Release workflow has published `:vX.Y.Z`, run `./scripts/deploy_all.sh` from the
repo root (each rack in its `RACKS` list, in order). For each rack it builds (`convox.yml` already points at the new tag), runs
`./rack-gateway-api migrate` against the new release, then promotes. Production never migrates on startup, so plain
`convox deploy` would skip migrations. To deploy one rack: `./scripts/deploy.sh <rack>`.

**Verifying a release:**
```bash
gh attestation verify oci://docker.io/docspringcom/rack-gateway:vX.Y.Z --repo DocSpring/rack-gateway
gh attestation verify rack-gateway-linux-amd64.tar.gz --repo DocSpring/rack-gateway
```

## Code Structure

```
internal/gateway/         - Gateway API server (see internal/gateway/AGENTS.md)
  auth/                   - OAuth + session management
  rbac/                   - RBAC manager and policies
  proxy/                  - Request forwarding logic
  audit/                  - Structured logging + redaction
  middleware/             - HTTP middleware (security, CSRF, sessions)
  ui/                     - Admin web interface (serves SPA)
cmd/rack-gateway/         - CLI entrypoint (see internal/cli/AGENTS.md)
web/                      - React SPA frontend (see web/AGENTS.md)
mock-oauth/               - Mock OAuth server for testing (see mock-oauth/AGENTS.md)
```

## Security & Production Readiness

See `internal/gateway/AGENTS.md` for detailed security considerations including sessions, CSRF, CSP, and TLS configuration.

## Web Frontend

See `web/AGENTS.md` for detailed web development guidelines, testing procedures, and CSP requirements.

## Refactor & Organization Policy (Important)

- Never optimize for “don’t break what’s working” when the structure is wrong. Prefer the obviously better organization and implement it decisively.
- Proactively refactor for clarity and maintainability without waiting for prompts when the intent is clear.

When in doubt, choose the straightforward, well‑named, maintainable structure — even if it means removing or renaming existing files. Don’t defer obvious organization or code quality improvements.

## 📋 Task Commands - ALWAYS USE THESE, NEVER RAW COMMANDS

**CRITICAL: Always use `task` commands instead of raw commands. Never use grep, pipes, or manual command construction.**

**IMPORTANT: All task commands automatically handle their dependencies. You NEVER need to manually rebuild or restart services before running tests. For example:**

- `task web:e2e` automatically rebuilds the gateway, restarts docker containers, and runs tests
- `task go:test` automatically downloads dependencies and runs tests
- `task docker:up` automatically builds all images before starting containers

### 🎯 Primary Commands

| Command         | Description                        | When to Use                                 |
| --------------- | ---------------------------------- | ------------------------------------------- |
| `task ci`       | Run ALL linters, tests, and builds | Full local run (CI runs it on every push)   |
| `task dev`      | Start dev stack and follow logs    | Starting development environment            |
| `task test`     | Run all tests                      | Quick test run during development           |
| `task lint`     | Run all linters and typecheck      | Before committing code                      |
| `task lint:fix` | Auto-fix linting issues            | When linters report fixable issues          |
| `task build`    | Build all binaries                 | Local binaries (the gateway is a testbypass build) |

### 🐳 Docker Development

| Command             | Description                   |
| ------------------- | ----------------------------- |
| `task docker:up`    | Start full dev stack          |
| `task docker:down`  | Stop and remove containers    |
| `task docker:reset` | Reset dev stack (recreate DB) |
| `task docker:logs`  | Tail logs for dev stack       |
| `task docker:wait`  | Wait for stack readiness      |

### 🔧 Go Development

| Command                     | Description                                           |
| --------------------------- | ----------------------------------------------------- |
| `task go:build`             | Build all Go binaries                                 |
| `task go:build:cli:nofido`  | Build CLI without libfido2 support (for CI)           |
| `task go:lint`              | Run Go linters (golangci-lint; no format check)       |
| `task go:test`              | Run Go unit and integration tests (uses test DB)      |
| `task go:test:unit`         | Run Go unit tests only                                |
| `task go:test:integration`  | Run Go integration tests against the built binaries   |
| `task go:e2e`               | Run CLI E2E tests                                     |
| `task go:imports`           | Fix all Go imports with goimports                     |

### 🌐 Web Development

See `web/AGENTS.md` for detailed commands and testing procedures.

| Command                   | Description                                           |
| ------------------------- | ----------------------------------------------------- |
| `task web:build`          | Build web SPA                                         |
| `task web:lint:fix`       | Auto-fix web linting issues (preferred over web:lint) |
| `task web:test`           | Run Vitest unit tests                                 |
| `task web:e2e`            | Run Playwright E2E tests (rebuilds containers)        |
| `task web:lint:typecheck` | TypeScript type checking only                         |

### 🧪 E2E Testing

| Command        | Description                          |
| -------------- | ------------------------------------ |
| `task e2e`     | Run ALL E2E tests                    |
| `task web:e2e` | Web E2E against dedicated test stack |
| `task go:e2e`  | CLI E2E against dedicated test stack |

### 🎭 Mock Services

| Command                 | Description             |
| ----------------------- | ----------------------- |
| `task mock-oauth:dev`   | Run mock OAuth server   |
| `task mock-oauth:lint`  | Lint mock OAuth code    |
| `task mock-oauth:build` | Build mock OAuth server |

### ⚠️ Common Mistakes to Avoid

**NEVER DO THIS:**

```bash
# ❌ WRONG - Never use raw commands
go test ./...
go build ./cmd/gateway
cd web && bun run test
grep "PASS" test_output.txt

# ❌ WRONG - Never pipe or filter test output
task test | grep -v "SKIP"
task go:test | head -20

# ❌ WRONG - Don't use lint without fix
task web:lint    # Use web:lint:fix instead
task go:lint     # Use go:lint:fix or lint:fix instead
```

**ALWAYS DO THIS:**

```bash
# ✅ CORRECT - Use task commands
task go:test
task build
task web:test
task ci  # Run everything, see full output

# ✅ CORRECT - Always use lint:fix, not lint
task lint:fix      # Fix all linting issues
task web:lint:fix  # Fix web linting issues
```

## Before Pushing

Run the focused checks for what you changed (`task lint:fix`, `task go:test:unit`, `task web:test`, a focused E2E
run). CI on GitHub then runs everything `task ci` runs:

- Web Biome lint via `bun run lint`
- Go linters (golangci-lint: vet, staticcheck and the rest; formatting is the hook's job)
- Go unit and integration tests (uses isolated test databases), and the unit tests' coverage floor
  (`task go:coverage:check`)
- Generated files up to date: `task generate` must leave no diff, so commit what it generates
- Web unit tests (Vitest)
- The iPhone app's Swift tests, when `mobile/` changes (`.github/workflows/mobile.yml`)
- Web and CLI E2E tests (Playwright + scripts)
- Full builds of all components
- Secrets, workflows, spelling and Dockerfiles (`task lint:secrets`, `task lint:actions`, `task lint:typos`,
  `task lint:docker`), with the Betterleaks, actionlint, zizmor, typos and hadolint versions pinned in `mise.toml`. A word typos should accept goes in
  `_typos.toml`; test data misspelled on purpose ends its line with `// spellchecker:disable-line`
- Migrations (`task lint:migrations`, `scripts/check_migrations.sh`), against the base commit (locally
  `origin/main`): each file named `<YYYYMMDDHHMMSS>_snake_case.sql` with its own timestamp, a new one timestamped
  after every migration on the base (rebase and rename it when main gets a later one), none renamed or deleted, and
  those in the latest `v*` release unchanged. Squawk (pinned in `mise.toml`, rules in `.squawk.toml`) lints the new
  and changed ones. A statement that has to break a rule says why on the line before it:
  `-- squawk-ignore ban-drop-column -- no released version reads it`
- Dependency licences (`task lint:licenses`, `scripts/check_licenses.sh`): OSV-Scanner (pinned in `mise.toml`)
  reads the licences of the Go modules and the web and docs packages from deps.dev and fails on one outside the
  script's allow list (permissive licences, MPL-2.0 and CC-BY-4.0). A package whose licence deps.dev gets wrong, or
  one that's fine for a stated reason (a build tool that's never published), goes in `osv-scanner.toml` with that
  reason. OSV-Scanner rather than Trivy: Trivy can't parse `web/bun.lock` (its GitHub-hosted package) and reports no
  licences for bun packages
- The OpenAPI spec (`task lint:openapi`, `scripts/check_openapi.sh`): Redocly lints `web/src/api/openapi.json`
  (`redocly.yaml`; exceptions with their reasons in `.redocly.lint-ignore.yaml`), so every operation has an `@ID`,
  `@Security` unless it's public, and its 2xx and 4xx responses. oasdiff fails on a change that breaks clients of the
  base commit's API: people run CLIs older than their gateway, and the phone app updates on its own. Make the change
  additive, or put `[breaking-api]` and the reason in a commit message. Redocly and oasdiff are pinned in `mise.toml`

**Screenshots go to VisualCI.** The web-e2e job takes the main screens (`web/e2e/screenshots`) and sends them to
VisualCI (`visualci.yml`); the pull request's VisualCI check waits until a changed screen is reviewed. Details, and
how to keep a screen the same from run to run, in `web/e2e/AGENTS.md`.

**The docs site** (`docs/`, the Deploy Docs workflow builds it on every pull request that changes it): the build
fails on a broken link, and on a page without its Markdown copy (`/<page>.md`, for AI assistants) or missing from
`llms.txt` and `llms-full.txt` (`docs/scripts/check-llms.ts`), and on a page without a unique title, a description,
its canonical URL, the social card or a place in the sitemap (`docs/scripts/check-seo.ts`). A new sidebar section in
`docs/src/sidebar.mjs` becomes a section of `llms.txt`. The site lives under `/rack-gateway` on GitHub Pages: pages
link from the site's root (`/getting-started/`), and `docs/src/plugins/remark-base-links.mjs` adds the base path.

**Flaky tests have a budget.** Playwright retries a failed web E2E test twice in CI, and the E2E workflow saves the
results (`playwright-results`). Every Sunday the Flake digest workflow (`scripts/flake_digest.sh`) lists the tests
that passed only on a retry and the jobs that passed only when re-run, and fails when a test flaked in more than two
runs that week. Fix the test or the cause of its flakes; don't raise the budget or add retries.

**If CI doesn't pass completely, the task is NOT done.**

## Database Maintenance

See `docs/src/content/docs/operations/database-maintenance.mdx` for complete database maintenance procedures including migrations and resets.

### Running SQL Queries

**Development database (local Docker):**

```bash
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_dev -c "YOUR_SQL_QUERY"
```

**Test database (local Docker):**

```bash
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_test -c "YOUR_SQL_QUERY"
```

Local databases: `gateway_dev` and `gateway_test`, user `postgres`. How to reach a deployed rack's database depends
on the deployment; see `AGENTS.local.md` when you have one.

**Examples:**

```bash
# Check deploy approval requests (local dev)
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_dev -c "SELECT id, message, status, created_at FROM deploy_approval_requests ORDER BY created_at DESC LIMIT 5;"

# Check users
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_dev -c "SELECT id, email, role FROM users;"

# Check API tokens
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_dev -c "SELECT id, name, created_by_email, role FROM api_tokens WHERE deleted_at IS NULL;"

# Check MFA methods for a user
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_dev -c "SELECT id, user_id, type, created_at FROM mfa_methods WHERE user_id = 1;"

# List all tables
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_dev -c "\dt"

# Describe table structure
docker exec -i rack-gateway-postgres-1 psql -U postgres -d gateway_dev -c "\d+ deploy_approval_requests"
```

## Important Instructions

- Don't leave old code lying around. When you see it, tidy it.
- We never maintain backwards-compatibility shims or legacy fallbacks.
- Work is complete only when CI is green on GitHub for the pushed commit.

## Directory Structure

```
.
├── cmd/                          # Go binaries
│   ├── gateway/main.go           # Gateway API server entrypoint
│   ├── mock-convox/main.go       # Mock Convox API for testing
│   └── rack-gateway/main.go      # CLI client (see AGENTS.md)
├── config/                       # Configuration files
│   ├── cli/                      # CLI config templates
│   └── cli-e2e/                  # E2E test configs
├── docs/                         # Documentation
│   ├── src/content/docs/         # The docs site (Astro/Starlight), published to GitHub Pages
│   ├── CONVOX_REFERENCE.md       # Convox API reference
│   ├── SCREENSHOTS.md            # Web UI screenshots (linked from README.md)
│   └── images/                   # Screenshot images
├── internal/                     # Go internal packages
│   ├── cli/                      # CLI implementation (all commands)
│   │   ├── sdk/                  # SDK client
│   │   └── webauthn/             # WebAuthn for CLI
│   ├── convox/                   # Convox-specific utilities
│   ├── gateway/                  # Gateway server (see AGENTS.md)
│   │   ├── app/                  # Application setup
│   │   ├── audit/                # Audit logging
│   │   ├── auth/                 # OAuth + sessions + MFA
│   │   ├── config/               # Configuration
│   │   ├── db/                   # Database layer and migrations
│   │   ├── email/                # Email notifications
│   │   ├── handlers/             # HTTP handlers (auth, API, MFA)
│   │   ├── middleware/           # HTTP middleware
│   │   ├── openapi/              # OpenAPI/Swagger generation
│   │   ├── proxy/                # Convox API proxy
│   │   ├── rbac/                 # Role-based access control
│   │   ├── routes/               # Route definitions
│   │   ├── security/             # Security notifications
│   │   └── token/                # API token service
│   ├── integration/              # Integration tests
│   └── tools/                    # Code generation tools
├── mock-oauth/                   # Mock OAuth server (see AGENTS.md)
├── reference/                    # Local checkouts of related repos (gitignored, see docs/CONVOX_REFERENCE.md)
├── scripts/                      # Utility scripts
├── taskfiles/                    # Task runner configs
├── web/                          # React SPA frontend (see AGENTS.md)
│   ├── e2e/                      # Playwright E2E tests
│   ├── public/                   # Static assets
│   ├── src/
│   │   ├── api/                  # API client (auto-generated)
│   │   ├── components/           # React components
│   │   ├── contexts/             # React contexts
│   │   ├── lib/                  # Utilities
│   │   └── pages/                # Page components
│   └── test-results/             # Playwright test artifacts
└── goober/                       # CSS-in-JS library (vendored)
```
