# Release notes: accessfy.ai Accessibility Gate

## 1.1.0 - 2026-12-21

### Added

- `scenario` input: check pages behind a login and pages that change after a click. A scenario file (YAML or JSON: `goto`, `click`, `fill`, `wait`, `audit`) runs in Chromium with Playwright installed in an earlier step; every `audit` step checks the page as the browser shows it at that moment, with the same gate inputs as `urls`. Job summary and pull request comment per audit step, one SARIF run per audit step, scenario mistakes and failed steps marked on their line of the file. Passwords come from secrets through `env` (`{ env: NAME }`) and are masked in the log. Needs an API key with the `mcp` scope.
- `deployment_status` events (Vercel, Netlify and other providers that report deployments to GitHub): the action checks the preview address when the deployment succeeds (`preview-paths`), writes one comment on the pull request of that commit and updates it on later deployments (`preview-comment`), and fails the job when the gate fails. Output `preview-url`. Examples in `examples/`.
- `fix-pr` input (off by default): asks accessfy.ai Code Fix for fixes, applies the ones it can place with certainty, opens one pull request from a new branch `accessfy/fix-...`, and posts a recheck comment on it. Off for pull requests from forks and for `pull_request_target`; no key, token or log goes into the pull request. Inputs `fix-pr-max`, `fix-pr-min-severity`; outputs `fix-pr-url`, `fix-pr-branch`, `fixes-applied`.
