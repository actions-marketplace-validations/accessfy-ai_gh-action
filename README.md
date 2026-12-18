# Accessfy Accessibility Gate (GitHub Action)

Site · [accessfy.ai](https://accessfy.ai) · [a1y.ai](https://a1y.ai) · Dashboard: [app.accessfy.ai](https://app.accessfy.ai)

Checks your web pages for accessibility problems (WCAG 2.2) every time your workflow runs, for example on each push or pull request.
If a page scores below your limit or has a critical problem, the job fails, so problems are caught before they reach your users.

[Türkçe](README.tr.md)

## Quick reference

| What | How |
|---|---|
| Add to a workflow | `uses: accessfy-ai/gh-action@v1` |
| API key | repository secret `ACCESSFY_API_KEY` → `api-key: ${{ secrets.ACCESSFY_API_KEY }}` |
| Pages to check | `urls:` (one per line) or `sitemap:` |
| When to fail | `threshold:` (score), `fail-on:` (severity), `level:` (A, AA or AAA) |
| Only new problems | `baseline:` + `only-new: true` |
| Comment on the pull request | `comment-on-pr: true` |
| Reports | `report: html,sarif` · `report-dir:` |

## What you need

- An accessfy.ai account on the **Pro plan or above**. CI checks (this action) start at Pro; only the REST API and the live bridge are Team and above; see [Plans](#plans).
- An API key with the **CI audit (audit:ci)** permission. Create it in the accessfy.ai dashboard: **Settings → API keys**. Keys look like `afy_live_…` and expire one year after you create them.
- The pages you check must belong to a site you added and verified in your accessfy.ai account.
- The pages must be reachable from the internet. accessfy.ai checks them from its own servers, not from your GitHub runner.
- **Requirements:** a runner that can run Node 24 actions. GitHub-hosted runners can. Self-hosted runners need [actions/runner](https://github.com/actions/runner/releases) v2.327.1 or newer, and not macOS 13.4 or older or 32-bit ARM (Node 24 does not run there). GitHub Enterprise Server needs version 3.19 or newer (its minimum runner, v2.328.0, runs Node 24), and the action must be made available on the server (GitHub Connect or a synced copy).

## Quick start

1. In your GitHub repository, go to **Settings → Secrets and variables → Actions** and add a secret named `ACCESSFY_API_KEY` with your key. Never write the key in the workflow file.
2. Add a workflow file, for example `.github/workflows/accessibility.yml`:

```yaml
name: Accessibility check

on: [push, pull_request]

jobs:
  accessibility:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only needed for the optional SARIF upload below
    steps:
      - name: Accessfy check
        id: accessibility
        uses: accessfy-ai/gh-action@v1
        with:
          urls: |
            https://example.com
            https://example.com/about
          api-key: ${{ secrets.ACCESSFY_API_KEY }}

      - name: Show results in GitHub Code Scanning (optional)
        uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.accessibility.outputs.sarif-valid == 'true'
        with:
          sarif_file: accessfy.sarif
          category: accessfy
```

3. Push. The results appear in the job log and in the job summary. If you added the upload step, they also appear under **Security → Code scanning**.

**Pull requests from forks:** GitHub does not give repository secrets to workflows started by a pull request from a fork, so `api-key` is empty there. The action notices this, writes "Skipped: pull requests from forks do not receive repository secrets…", and finishes successfully with `exit-reason: skipped-no-key`; nothing is scanned and no scan is used. Pull requests from branches of your own repository and pushes are checked as usual. Do not switch to `pull_request_target` to get the secret: it runs with your secrets and can run code from the fork, which could steal the key.

## Inputs

| Input | What it does | When to change it | Default |
|---|---|---|---|
| `urls` | The pages to check. One address per line, or separated by a comma followed by a space. A comma without a space is part of the address (so `?ids=1,2` stays whole). Lines starting with `#` are ignored. Up to `max-pages` addresses (default 50). Leave empty when you use `sitemap` or `urls` in `.accessfyrc.json`. | Always, unless you use `sitemap`. | — |
| `api-key` | Your accessfy.ai API key. Pass it from secrets: `${{ secrets.ACCESSFY_API_KEY }}`. | Always. | required |
| `level` | Gate level: `A`, `AA` or `AAA`. Every page is always checked against all WCAG 2.2 criteria up to AAA, and the score and counts come from that check. `level` only sets which findings count for the gate (critical findings and failed criteria). | Use `AAA` for the strictest gate. | `AA` |
| `threshold` | Lowest score (0–100) that still passes. | Raise it to make the gate stricter. | `80` |
| `fail-on-critical` | Fail the job if any critical problem is found, whatever the score. `true` or `false`. | Set `false` to judge by score only. | `true` |
| `sarif-file` | File name for the SARIF report (a standard format that GitHub Code Scanning reads). | If you want another file name. | `accessfy.sarif` |
| `live` | Lets you watch the check live in the accessfy.ai dashboard. The link is printed in the log. `true` or `false`. | To follow a check as it runs or share it with your team. | `false` |
| `api-url` | accessfy.ai dashboard address. | Normally leave it unset. | `https://app.accessfy.ai` |
| `dashboard-url` | Address used for the live-view link. | Normally leave it unset. | `https://app.accessfy.ai` |
| `engine-url` | No longer used. It is ignored and shows a warning. | Remove it from old workflows. | none |
| `preview-paths` | On a `deployment_status` event (Vercel, Netlify and other providers that report deployments to GitHub): the paths to check on the preview address, one per line. Only paths that start with a single `/` are used. | To check more than the home page of a preview. | `/` |
| `preview-comment` | On a `deployment_status` event: write one comment with the result on the pull request of the deployed commit, and update it on later deployments. `true` or `false`. | Set `false` to keep only the job summary. | `true` |
| `fix-pr` | After the check, ask Accessfy Code Fix for fixes, apply them to your source files and open one pull request with the changes (branch `accessfy/fix-...`). Off for pull requests from forks and for `pull_request_target`. `true` or `false`. | To get ready-made fixes as a pull request (plan limits apply). | `false` |
| `fix-pr-max` | Ask for at most this many fixes in one run (1–50). | To keep fix pull requests small. | `20` |
| `fix-pr-min-severity` | Fix only issues at this severity or above: `critical`, `serious`, `moderate` or `minor`. | To start with the most serious issues. | `minor` |
| `scenario` | Path of a scenario file (YAML or JSON) that signs in and opens pages step by step (`goto`, `click`, `fill`, `wait`, `audit`); every `audit` step checks the page as the browser shows it at that moment. Needs Playwright installed in an earlier step and an API key with the `mcp` scope. `urls` and `sitemap` are not used then. See [Check pages behind a login](#check-pages-behind-a-login-scenario). | To check a dashboard, a checkout or a dialog that needs a login or a click. | — |

`fail-on-critical` and `live` accept only `true` or `false`. Any other value (for example `yes` or `1`) stops the job with an input error, so a typo can never quietly loosen your gate.

## Outputs

| Output | What it contains | When to use it |
|---|---|---|
| `score` | The lowest score among the checked pages (0–100). Empty if no page could be scored. | To show or compare the score in later steps. |
| `passed` | `true` if every page passed, otherwise `false`. Empty when the check was skipped (pull request from a fork). | To run later steps only on pass or fail. |
| `summary` | A readable summary of the results (Markdown). | To post the result somewhere else, for example as a pull request comment. |
| `sarif-file` | Path to the SARIF report. Empty if no report was written. | To upload or keep the report. |
| `sarif-valid` | `true` if the SARIF report is complete. `false` if any page check failed; then no report is written. | Make the Code Scanning upload depend on this (see the examples). |
| `sarif-truncated` | `true` if the report was too large for GitHub Code Scanning and was shortened. The most serious findings are kept. | To warn that some findings are only in the dashboard. |
| `preview-url` | The preview address that was checked on a `deployment_status` event. Empty otherwise. | To link the checked preview in later steps. |
| `fix-pr-url` | Link to the fix pull request. Empty when none was opened. | To show or review the fix pull request. |
| `fix-pr-branch` | Branch of the fix pull request (`accessfy/fix-...`). Empty when none was opened. | To run more steps on the fix branch. |
| `fixes-applied` | Number of fixes applied in the fix pull request (`0` when `fix-pr` is off or nothing could be applied safely). | To report how many issues were fixed. |

## CI features: baseline, thresholds, sitemap, PR comment, reports

| Input | What it does | Default |
|-------|--------------|---------|
| `sitemap` | Scan the URLs in a sitemap (index and `.xml.gz` supported, same host only) | — |
| `max-pages` | Scan at most this many pages (1-1000). A larger `maxPages` in `.accessfyrc.json` is capped at 1000, and the log says so. The page limit per run depends on your plan (Free 1; paid plans: https://accessfy.ai/pricing); pages over it are not scanned (see [Plans](#plans)) | `50` |
| `concurrency` | Pages scanned at the same time (1-10); the action waits when the server asks it to slow down | `3` |
| `fail-on` | Fail on findings at this severity or above: `critical`, `serious`, `moderate`, `minor`, `none` | follows `fail-on-critical` |
| `min-score` | Minimum score (0-100) for every page | follows `threshold` |
| `baseline` | Baseline file in the repository; the report shows new, fixed and unchanged findings | — |
| `only-new` | Fail only on findings that are not in the baseline | `false` |
| `update-baseline` | Write this run's findings to the baseline file (does not fail the job) | `false` |
| `config` | Settings file path | `.accessfyrc.json` in the workspace root |
| `comment-on-pr` | One pull request comment, updated on every run (needs `permissions: pull-requests: write`) | `false` |
| `github-token` | Token for the comment | `${{ github.token }}` |
| `summary` | Write the report to the job summary | `true` |
| `lang` | Language of the job summary, the comment and the messages: `en`, `tr` or `nl` | `en` |
| `report` | Extra report files, comma separated: `pdf`, `xlsx`, `html`, `sarif`, `md`, `json`. The same reports as the Chrome extension and the CLI (`accessfy audit --report`) | — (none) |
| `report-dir` | One folder inside the workspace for every report file (job summary copy, JSON report, baseline, PR comment and the `report` formats) | `accessfy-report` |

`report-dir`, `baseline`, `sarif-file` and `config` must stay inside the workspace. A path that leaves it, with `..`, an absolute path or a symbolic link that points outside, is refused, so the action never reads or writes files outside your checkout. With `update-baseline: true`, the baseline file (from the input or from `.accessfyrc.json`) must end in `.json` and must not be in a folder whose name starts with a dot, such as `.github`. The action checks this before it scans any page.

How to read the job summary and the comment: the heading gives the number of violations, the same number as the Chrome extension. The table below it lists the violations; a row marked "needs review" is counted as a violation, but a person should confirm it. Improvement suggestions (best practice) are not violations: they have their own section and are not counted in the violations.

About `report`: Excel, HTML, SARIF, Markdown and JSON are made on the runner from the scan result. PDF is the same PDF the dashboard makes, so it needs a saved scan of a verified site. The action runs on the Pro plan and above, so these reports are always full reports that list every finding. If a file you asked for cannot be written, the job fails with `exit-reason: report-error` and the message says why.

| Output | Meaning |
|--------|---------|
| `new-count` | New findings against the baseline |
| `fixed-count` | Fixed findings against the baseline |
| `locked-count` | Findings whose details are locked on your plan |
| `ignored-count` | Findings ignored by `.accessfyrc.json` (the score does not change) |
| `pages-scanned` | Pages scanned with a score |
| `stopped-early` | `true` when the plan or the monthly quota stopped the run early |
| `exit-reason` | `passed`, `gate-failed`, `scan-error`, `stopped-early`, `report-error` or `skipped-no-key` (pull request from a fork; no check ran) |
| `report-dir` | Report folder (`accessfy-report/` unless you set the `report-dir` input) |
| `report-files` | Report files written in this run, one per line |
| `comment-url` | Link to the pull request comment |

```yaml
permissions:
  contents: read
  pull-requests: write      # comment-on-pr
  security-events: write    # upload-sarif
steps:
  - uses: actions/checkout@v4
  - uses: accessfy-ai/gh-action@v1
    id: accessibility
    with:
      api-key: ${{ secrets.ACCESSFY_API_KEY }}
      sitemap: https://staging.example.com/sitemap.xml
      max-pages: 25
      baseline: accessfy/baseline.json
      only-new: true
      fail-on: serious
      comment-on-pr: true
      report: html,xlsx
  - uses: github/codeql-action/upload-sarif@v3
    if: always() && steps.accessibility.outputs.sarif-valid == 'true'
    with:
      sarif_file: ${{ steps.accessibility.outputs.sarif-file }}
      category: accessfy
  - uses: actions/upload-artifact@v4
    if: always()
    with:
      name: accessfy-report
      path: ${{ steps.accessibility.outputs.report-dir }}
```

`.accessfyrc.json` (or the `"accessfy"` field in `package.json`) is read by the CLI, this action and the VS Code extension:

```json
{
  "level": "AA",
  "failOn": "serious",
  "minScore": 85,
  "baseline": "accessfy/baseline.json",
  "ignore": { "rules": ["color-contrast"], "selectors": ["#cookie-banner *"], "paths": ["/legacy/**"] }
}
```

Ignored findings do not change the score or the total; the report says "N findings ignored by config". Locked findings (details hidden on your plan) are matched in the baseline by severity and order only.

## When does the job fail?

The job fails (exit code 1) when:

- a page scores below `threshold`;
- a page has a critical problem and `fail-on-critical` is `true`;
- a page could not be scored (for example, the page was empty or blocked). A missing score never counts as a pass;
- the check could not run (missing or wrong key, plan, network, or a wrong input).

The job passes (exit code 0) only when every page passes.

## Plan, key and limits

- **Plans:** <a id="plans"></a>the same plan rules as the Accessfy Chrome extension. Every plan gets the same score and the same finding counts for the same page; plans differ in how much detail you see and which tools you can use.

  <!-- afy:plan-block:start (generated by scripts/kanal-plan-metni.ts from src/lib/plans/catalog.ts; do not edit by hand) -->
  | Plan | What you get |
  |---|---|
  | No account | Score, finding counts and the details of the 5 most important findings (Chrome extension and website check). The tools in your editor, the MCP server and the CLI need at least a free account and a key. |
  | Free (free account) | Works with your key (MCP server, CLI, VS Code, editor kits). One page per check, the details of every A and AA finding on that page, summary PDF and Excel reports. |
  | Pro | Everything in Free, plus multi-page scans (as many pages as your plan allows, the same in every channel), WCAG AAA findings, AI code fix suggestions, full PDF and Excel reports, CI checks (the GitHub Action and the `accessfy` command in CI, `audit:ci` key scope). |
  | Team and above | Everything in Pro, plus the REST API and the live bridge. |
  <!-- afy:plan-block:end -->

  Prices and the full list: https://accessfy.ai/pricing
- **Key:** dashboard → Settings → API keys, with the **CI audit (audit:ci)** permission. Valid for one year; create a new one and update the secret before it expires.
- **Monthly allowance:** each page checked counts as one scan in your plan's monthly scan allowance. Monthly scans: Free 300 (at most 30 a day); on paid plans your plan's limits apply. One count is shared by every Accessfy tool (dashboard, Chrome extension, VS Code, MCP server and CLI, Claude Code, test-matchers, GitHub Action, Netlify, REST API); in a run of several pages each page counts as one scan. Pages per run: Free 1; on paid plans the page limit per run depends on your plan. The action sends the workflow run ID (`X-CI-Run-Id`) and the server counts the pages of that run; when the limit is reached (`run_page_limit`) the remaining pages are not scanned and do not use monthly scans, and the log, the annotation and the job summary say so (`exit-reason: stopped-early`).
- **Pages are checked a few at a time** (`concurrency`, default 3; the first page alone). A page check that takes longer than 3 minutes is stopped and counts as failed. Long lists take longer; split them into several steps if needed.

## Common problems

| What you see | What it means | What to do |
|---|---|---|
| `api-key` is empty | The secret is missing. (On a pull request from a fork the action skips the check instead of failing; see below.) | Add the `ACCESSFY_API_KEY` secret. For runs started by Dependabot, add it under **Settings → Secrets and variables → Dependabot** too. |
| The key is invalid or expired | The key is wrong, was revoked, or is more than one year old. | Create a new key and update the secret. |
| The key does not have permission | The key lacks the **CI audit (audit:ci)** permission. | Create a key with that permission. |
| Your plan does not include this | Your plan does not include this tool. | Upgrade your plan. |
| The site is not verified | The page does not belong to a verified site in your account. | Add the site in the dashboard and verify it. |
| Monthly scan limit reached | You have used all scans for this month. | Wait for the monthly renewal or upgrade your plan. |
| Too many requests | Too many checks in a short time. | The action waits and retries up to two times by itself. If it still fails, run the job again later. |
| Service temporarily unavailable | accessfy.ai is briefly unavailable. | The action retries up to two times. Run the job again later. |
| No SARIF report / `sarif-valid` is `false` | At least one page check failed, so the report would be incomplete. An incomplete report could wrongly mark open problems as fixed in Code Scanning. | Read the reason in the job log, fix it, run again. |

**Pull requests from forks:** GitHub does not give secrets to these runs, so `api-key` is empty. The action skips the check with a notice and succeeds (`exit-reason: skipped-no-key`, `passed` empty, no SARIF). Do not use the key under `pull_request_target`; code from a fork could steal it.

## More examples

### Strict check

```yaml
- uses: accessfy-ai/gh-action@v1
  with:
    urls: https://example.com
    level: AAA
    threshold: 95
    api-key: ${{ secrets.ACCESSFY_API_KEY }}
```

### Watch live in the dashboard

```yaml
- uses: accessfy-ai/gh-action@v1
  with:
    urls: https://example.com
    live: true
    api-key: ${{ secrets.ACCESSFY_API_KEY }}
```

### Post the report as a pull request comment

```yaml
permissions:
  contents: read
  pull-requests: write   # needed for comment-on-pr
steps:
  - uses: accessfy-ai/gh-action@v1
    with:
      urls: https://example.com
      api-key: ${{ secrets.ACCESSFY_API_KEY }}
      comment-on-pr: true
```

The action writes one comment and updates the same comment on every run, so the pull request does not fill up with copies. If you pass outputs such as `summary` to your own scripts, pass them through `env:`, not by writing `${{ }}` inside the script. This keeps page content from being run as code.

### Custom report file name

```yaml
- uses: accessfy-ai/gh-action@v1
  id: accessibility
  with:
    urls: https://example.com
    sarif-file: accessibility-report.sarif
    api-key: ${{ secrets.ACCESSFY_API_KEY }}

- uses: github/codeql-action/upload-sarif@v3
  if: always() && steps.accessibility.outputs.sarif-valid == 'true'
  with:
    sarif_file: accessibility-report.sarif
    category: accessfy
```

Note: the checked pages are live web addresses, not files in your repository. So findings are listed under **Security → Code scanning**, but they are not attached to lines of code in a pull request. Use the job summary or a comment to show them in the pull request.

In the SARIF file each finding's location is the page path relative to the site root (for example `products/shoes`, and `./` for the home page), and the site address is in `originalUriBaseIds`. Code scanning refuses absolute `https://` addresses, so this keeps the upload working.

### Check preview deployments (Vercel, Netlify)

Vercel and Netlify report every deployment to GitHub. Run the action on the `deployment_status` event: it checks the preview address when the deployment succeeds, writes one comment on the pull request of that commit (and updates it on the next deployment), and fails the job when the gate fails, so a branch protection rule can block the merge.

```yaml
on:
  deployment_status:
permissions:
  contents: read
  pull-requests: write
jobs:
  accessibility:
    if: github.event.deployment_status.state == 'success'
    runs-on: ubuntu-latest
    steps:
      - uses: accessfy-ai/gh-action@v1
        with:
          api-key: ${{ secrets.ACCESSFY_API_KEY }}
          preview-paths: |
            /
            /pricing
```

Full examples: [`examples/vercel-preview.yml`](examples/vercel-preview.yml) and [`examples/netlify-preview.yml`](examples/netlify-preview.yml). accessfy.ai checks pages on sites you verified in your account: give your previews an address on your verified domain (for example a preview domain such as `preview.example.com`), or the check reports that the site is not verified. To check inside the Netlify build instead, use the Accessfy Netlify plugin.

### Open a pull request with fixes

With `fix-pr: true` the action asks Accessfy Code Fix (plan limits apply) for fixes to the issues it found, applies them to your source files and opens one pull request from a new branch `accessfy/fix-...`. It changes only accessibility attributes it can place with certainty (for example `alt`, `aria-label`, `lang`, `role`); every other fix is listed in the pull request for a person, with the suggested code. When a preview of the fix branch is deployed, the recheck comment on that pull request is updated with the new score.

```yaml
permissions:
  contents: write
  pull-requests: write
steps:
  - uses: actions/checkout@v4
  - uses: accessfy-ai/gh-action@v1
    with:
      urls: https://example.com
      api-key: ${{ secrets.ACCESSFY_API_KEY }}
      fix-pr: true
```

Also turn on **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests**. Fix pull requests are off for pull requests from forks and for `pull_request_target`, and no key, token or log is written into the pull request. Full example: [`examples/fix-pr.yml`](examples/fix-pr.yml).

### Check pages behind a login (scenario)

Pages behind a login, and pages that change after a click (a menu, a dialog, a checkout step), cannot be checked by address alone. With `scenario` the action runs a scenario file in Chromium on the runner: it signs in, clicks, waits, and checks the page at every `audit` step as the browser shows it at that moment. Install Playwright in an earlier step; keep passwords in secrets and pass them through `env`.

```yaml
steps:
  - uses: actions/checkout@v4
  - run: npm ci && npm run build && (npm start &)          # your app on http://127.0.0.1:3000
  - run: npm install --no-save playwright && npx playwright install --with-deps chromium
  - uses: accessfy-ai/gh-action@v1
    env:
      ADMIN_PASSWORD: ${{ secrets.E2E_ADMIN_PASSWORD }}
    with:
      api-key: ${{ secrets.ACCESSFY_API_KEY }}
      scenario: e2e/accessfy-scenario.yml
```

```yaml
# e2e/accessfy-scenario.yml
name: Admin area
baseUrl: http://127.0.0.1:3000
steps:
  - goto: /login
  - audit: Sign-in page
  - fill: { selector: "#email", value: ci-admin@example.com }
  - fill: { selector: "#password", value: { env: ADMIN_PASSWORD } }
  - click: "button[type=submit]"
  - wait: { url: "**/dashboard" }
  - audit: Dashboard
  - click: "#open-settings"
  - wait: "[role=dialog]"
  - audit: Settings dialog
```

The job summary (and with `comment-on-pr: true` one pull request comment) lists every audit step with its score and findings, and every step with its result. A step that cannot be done (for example a selector that matches nothing) is marked on its line of the scenario file, and the steps after it are not run. The gate inputs (`level`, `threshold`, `min-score`, `fail-on`, `fail-on-critical`) work the same as for `urls`; `sarif-file` gets one SARIF run per audit step. Each audit needs an API key with the `mcp` scope (add it to the same key as `audit:ci`). A mistake in the scenario file is reported on its line before the browser starts; a plain password in the file is refused. On a `deployment_status` event the scenario's `baseUrl` becomes the preview address. Locally, the same file runs with `accessfy scan --scenario`.

## Version pinning

`@v1` always points to the newest v1 release. For extra supply-chain safety, you can pin the action to a full commit SHA instead: `uses: accessfy-ai/gh-action@<40-character SHA>  # v1.x.y`.

The action runs on Node 24; see **Requirements** under [What you need](#what-you-need) for runner and GitHub Enterprise Server versions.

## Data and privacy

- No telemetry.
- The action only talks to the accessfy.ai dashboard (`https://app.accessfy.ai`). It sends the page addresses, your settings (level, threshold, critical-problem rule) and your key.
- The key is hidden in the job log from the very start.
- The SARIF report is written only on your runner.
- Text from the checked pages is made safe before it is written to the job summary (links, images and HTML in it do not work).

## Accessibility of the action itself

All output is text (job log, job summary, SARIF). Colour never carries meaning on its own.

## What automated checks cannot do

Automated checks find the problems a machine can measure. 0 findings does not mean the page conforms to WCAG: keyboard use, screen-reader use and content still need a human review. The job summary and the pull request comment say this too.

## Support

Website: [accessfy.ai](https://accessfy.ai) · [a1y.ai](https://a1y.ai)

- Help and questions: https://accessfy.ai/support or info@accessfy.ai.
- Send the run link and the message from the job log. Never send your API key; accessfy.ai will never ask for it.

## License

Proprietary software. © 2026 A1Y TECHNOLOGY LTD (accessfy.ai). All rights reserved. You need a valid accessfy.ai account and API key to use it. Terms: https://accessfy.ai/terms.
