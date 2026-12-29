# Claude security review

The vals-ai organization ruleset runs `.github/workflows/security-review-ruleset.yml` from this public repository at a pinned commit. No workflow files are required in target repositories. Keep the ruleset in **Evaluate** mode for advisory reviews without new merge or push restrictions.

## Setup

Set the vals-ai organization Actions secret `ANTHROPIC_SECURITY_REVIEW_API_KEY` to a dedicated Anthropic inference API key, with access to enrolled repositories. The retained backup is `management/claude-security-review` in vals-bench Secrets Manager (`us-east-1`), managed through shared-infra. Rotations must update both copies. Scanner jobs have no AWS permissions or application secrets.

Use an Anthropic workspace spending limit. The workflow's 50-minute job limit and 40-minute scanner timeout are not monetary caps. Reviewing sends repository code to Anthropic.

## Behavior

Review same-repository PRs by human authors with current write access, including
drafts. The ruleset triggers on open, reopen and synchronize. GitHub ignores
event filters such as `ready_for_review` here. Changing scope does not scan open
PRs until the next trigger. New pushes cancel superseded runs. Synchronize waits
90 seconds before checking the live PR head and author permission.

Open, reopen and manual reruns request a full review. On pushes, the workflow
checks GitHub artifact metadata for a successful full review of this PR with
the same merge base, workflow and reusable workflow revision. It never loads
code or data from the artifact. Missing or expired evidence, rewritten history,
sensitive paths, binary changes, large deltas and decision errors request a
full review. Otherwise Haiku 5.5 sees the PR file inventory and the entire diff
since that full review. It evaluates the combined effect of those changes on
access, data exposure, execution, isolation and other security controls. A change
to sort order alone can skip review. A one-line change to which records a user
can read needs review. The metrics record this policy as `security-impact-v1`.
Only an explicit SKIP can suppress the reviewer. Skipped and cancelled pushes
do not advance the baseline.

Full reviews run Opus 5.6 against the cumulative PR with read-only file tools.
The CLI stops at an estimated $2 per invocation. This can overshoot on a single
request. A context overflow can start a second invocation without the inline
diff. Other failures and budget stops fail the advisory job. The workflow keeps
upstream rule-based exclusions and disables the extra model filter. Treat model
output as advisory, especially for PRs containing untrusted text.

## Compare decisions

Set repository Actions variable `SECURITY_REVIEW_SHADOW=true` to run one full
review even for a SKIP. These extra reviews leave the decision baseline unchanged.
Remove the variable to resume skipping. The pinned workflow grants read access
to Actions metadata and repository contents and write access to PR comments.

Each routed run keeps `metrics.json` for 30 days. Findings and scanner logs
remain available for seven days. In a shadow cohort, add reviewer estimates for
the baseline. For gated cost add gate estimates and reviewer estimates only
where the decision was not SKIP. Count confirmed unique issues by PR and root
cause, and check whether each was found before merge on a retained review.
A finding count alone cannot establish precision. Keep incomplete runs separate
and reconcile estimates with provider billing, including cancelled calls.

## Maintenance

Keep repository IDs aligned with the reviewed scope and leave the organization
ruleset in Evaluate mode. Actions and the dedicated secret must be available
in each selected repository. The checkout, scanner, CLI and reusable workflow
are pinned. The scanner still installs floating Python dependencies.

## Large pull requests

The GitHub single-diff API rejects PRs over 300 files. Its file-list API also
requires pagination. The adapter uses a full checkout of the event's head and
base commits to obtain the diff from their merge base, and reads every page of
the file inventory. The comment publisher also paginates all changed files so
findings beyond file 100 can appear on the PR. An incomplete inventory, changed PR revision, shallow
checkout, dirty tracked files or ambiguous merge base stops the scan. The
upstream generated-file and directory filters remain unchanged. GitHub caps
the file-list API at 3,000 files; larger PRs stop rather than silently omit files.

The reviewed source, pinned upstream scanner and pinned adapter are separate
checkout directories. The PR's source cannot replace the scanner or adapter.
The upstream patch must apply exactly; an incompatible upstream update stops
before the scan. The existing completed-result check still applies.

The pinned upstream scanner ignores its `claudecode-timeout` input. The adapter
passes the exported `CLAUDE_TIMEOUT` value to the scanner process and accepts
integer limits from 1 to 40 minutes. Without that variable, the upstream
20-minute default remains. Invalid limits stop the scan. A process timeout still
produces an error and cannot pass the completed-result check.

Run `make format`, `make typecheck` and `make test` for adapter changes. Tests
fetch only three source files at the pinned public upstream commit and cache them
under `.cache/`. They execute the patched client against synthetic Git history
and HTTP responses without an Anthropic key or paid model calls.

The adapter and reusable workflow are pinned independently. Review and retain
the adapter commit before updating the workflow's adapter pin. Activation also
requires a new reusable-workflow pin in `security-review-ruleset.yml` and an
explicit organization ruleset update. This change does not update the active
ruleset or bypass a failed review.
