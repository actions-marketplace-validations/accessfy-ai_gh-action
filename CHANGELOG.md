# Changelog

Format: Keep a Changelog. Versioning: SemVer. `@v1` always points to the newest 1.x release.

## 1.1.1 - 2026-12-18

Site · [accessfy.ai](https://accessfy.ai)

### Changed

- One policy for every Accessfy channel. Accessfy CI checks (this action with `urls` or `sitemap`, the `audit:ci` key scope) are on the Pro plan and above. The plan decision stays on the server; the action shows the server's answer.
- Plan messages in the log, the annotations and the job summary name the plan needed for CI checks and for the WCAG AAA gate level (English, Turkish and Dutch).
- README: the free plan is called **Free** (formerly Start). A free account sees every violation in detail on one page (AAA details on paid plans). Monthly scans, one count for every Accessfy tool; each page counts as one scan. The `scenario` mode uses a key with the `mcp` scope and also runs on the Free plan. For fix pull requests (`fix-pr`, Accessfy Code Fix) plan limits apply; AI features are open with AI credits, including Free. The plan blocks in the README and `action.yml` follow the plan catalog.
- Pages per run follow your plan (the server counts the pages of one workflow run by `X-CI-Run-Id`). When the limit is reached (`run_page_limit`), the remaining pages are not scanned and the log, annotation and job summary say so in English, Turkish and Dutch (`exit-reason: stopped-early`). `max-pages` still accepts up to 1000 and defaults to 50.
- The package licence field reads `SEE LICENSE IN LICENSE`.

## 1.1.0 - 2026-12-21

### Added

- `scenario` input: check pages behind a login and pages that change after a click. A scenario file (YAML or JSON: `goto`, `click`, `fill`, `wait`, `audit`) runs in Chromium with Playwright installed in an earlier step; every `audit` step checks the page as the browser shows it at that moment, with the same gate inputs as `urls`. Job summary and pull request comment per audit step, one SARIF run per audit step, scenario mistakes and failed steps marked on their line of the file. Passwords come from secrets through `env` (`{ env: NAME }`) and are masked in the log. Needs an API key with the `mcp` scope.
- `deployment_status` events (Vercel, Netlify and other providers that report deployments to GitHub): the action checks the preview address when the deployment succeeds (`preview-paths`), writes one comment on the pull request of that commit and updates it on later deployments (`preview-comment`), and fails the job when the gate fails. Output `preview-url`. Examples in `examples/`.
- `fix-pr` input (off by default): asks accessfy.ai Code Fix for fixes, applies the ones it can place with certainty, opens one pull request from a new branch `accessfy/fix-...`, and posts a recheck comment on it. Off for pull requests from forks and for `pull_request_target`; no key, token or log goes into the pull request. Inputs `fix-pr-max`, `fix-pr-min-severity`; outputs `fix-pr-url`, `fix-pr-branch`, `fixes-applied`.

## 1.0.0

First release.

### Checks and gate

- WCAG 2.2 checks for a list of URLs (every page is checked up to AAA; `level` A, AA or AAA is the gate level) through the accessfy.ai dashboard API (`/api/audit/ci`) with an API key that has the `audit:ci` scope. Default address: https://app.accessfy.ai.
- Same score and same finding counts as the accessfy.ai Chrome extension for the same page. The job summary and the pull request comment show the score (to 0.1) and the number of violations; the violations table marks rows that need a human review, and improvement suggestions (best practice) have their own section.
- Gate: `threshold` (0-100) and `fail-on-critical`; the local gate also fails a page when the server says "passed" but the score is below the threshold or a critical violation is present. A page without a score never passes, even with `threshold: 0`.
- Inputs for CI: `sitemap` (index and `.xml.gz`, same host only), `max-pages` (1-1000, default 50), `concurrency` (1-10, default 3), `fail-on`, `min-score`, `baseline`, `only-new`, `update-baseline`, `config` (`.accessfyrc.json`), `comment-on-pr` with `github-token` (one pull request comment, updated in place), `summary`, `lang` (`en`, `tr` or `nl`), `report` and `report-dir`.
- Outputs for CI: `new-count`, `fixed-count`, `locked-count`, `ignored-count`, `pages-scanned`, `stopped-early`, `exit-reason`, `report-dir`, `report-files`, `comment-url`.
- `report`: extra report files in the same formats as the Chrome extension and the CLI (`pdf`, `xlsx`, `html`, `sarif`, `md`, `json`). All report files go to one folder (`report-dir`, default `accessfy-report/`). A file that cannot be written fails the job with `exit-reason: report-error`.
- The severity breakdown counts WCAG findings only; advisories (best practice) are shown as a separate count. Score and total do not change.
- A run that the plan or the monthly quota stopped early is red (`exit-reason: stopped-early`); the remaining URLs are listed as not scanned.
- Scans run in a small pool and wait when the server asks them to (`Retry-After`); quota, plan and key refusals stop new scans.
- Pull requests from forks get no repository secrets: with an empty `api-key` the action skips the check with a notice and succeeds (`exit-reason: skipped-no-key`). Any other run with an empty key still fails with a clear error.
- `maxPages` in `.accessfyrc.json` is capped at the action limit (1000), with a note in the log.
- The job log and the annotations use the same numbers as the job summary: score to 0.1 (comma in Turkish), violations without improvement suggestions, WCAG-only severity breakdown.

### SARIF

- SARIF 2.1.0 output; results from several URLs are merged into one run (`artifactLocation.index` is turned into `uri`, `originalUriBaseIds` is kept).
- GitHub code scanning limits (25,000 results, 10 MB gzip): the most severe results are kept; warning, summary note and `sarif-truncated` output.
- If any URL scan failed or produced no SARIF, no SARIF file is written (`sarif-valid: false`), so an incomplete upload can never close open alerts by mistake.

### Messages and safety

- Messages are in English by default, in Turkish with `lang: tr` and in Dutch with `lang: nl`. They say what happened and what to do, without HTTP status codes (expired key, wrong key, missing `audit:ci` scope, plan, unverified site, read-only account, quota, rate limit, temporary outage, firewall or CDN block).
- `report-dir`, `baseline`, `sarif-file`, `config` and the `report` files must stay inside the workspace: `..`, absolute paths and symbolic links that point outside are refused (real-path check, links are not followed). With `update-baseline`, the baseline (from the input or from `.accessfyrc.json`) must be a `.json` file outside folders whose name starts with a dot; this is checked before any page is scanned.
- An unexpected crash prints a short message; the stack trace goes only to the debug log (`ACTIONS_STEP_DEBUG`).
- The API key is masked in the log from the very start; the mask command is escaped.
- Text from scanned pages is made safe before it reaches the job summary (links, images and HTML do not work); dashboard links accept only http(s) addresses without user names or passwords.
- `fail-on-critical`, `live` and the other true/false inputs accept only `true` or `false`; `threshold` must be a plain number from 0 to 100; `urls` must be http(s) without user names or passwords.
- A comma inside a URL (`?ids=1,2`) does not split it; only line breaks and "comma + space" separate URLs.
- Requests retry network errors and temporary 503 responses at most twice; quota refusals are not retried; waits follow `Retry-After` up to 61 seconds.
- The job summary and the `summary` output are shortened at a line break below 900 KB; server error texts are cut at 500 characters; annotations follow GitHub's limit of 10 per level (the 10th says how many more).
- Runtime: Node 24.
- `engine-url` is deprecated and ignored with a warning; the live view opens through `api-url`.
