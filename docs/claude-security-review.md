# Claude security review

The vals-ai organization ruleset runs `.github/workflows/security-review-ruleset.yml` from this public repository at a pinned commit. No workflow files are required in target repositories. Keep the ruleset in **Evaluate** mode for advisory reviews without new merge or push restrictions.

## Setup

Set the vals-ai organization Actions secret `ANTHROPIC_SECURITY_REVIEW_API_KEY` to a dedicated Anthropic inference API key, with access to enrolled repositories. The retained backup is `management/claude-security-review` in vals-bench Secrets Manager (`us-east-1`), managed through shared-infra. Rotations must update both copies. Scanner jobs have no AWS permissions or application secrets.

The review job sends code to Anthropic. During the comparison, selected internal
and private repositories also send scoped changes to OpenAI through the Vals
Bench gateway. Use separate expiring, query-only, single-model credentials
for `SECURITY_REVIEW_LUNA_TOKEN` and `SECURITY_REVIEW_ASTRA_TOKEN`. The managed
service key stays outside GitHub. Gateway budget checks can lag usage.

## Behavior

Human same-repository PRs, including drafts, trigger on open, reopen and
synchronize. A new push cancels the prior run. The workflow waits 90 seconds
on pushes, then verifies the open PR head and current author write access.

On pushes the workflow checks GitHub metadata for a successful full review
of the same PR, merge base, workflow and pinned primary revision. A verified
ancestor starts the cumulative unreviewed diff. Without one, triage starts at
the merge base. Skips, silent audits and cancelled reviews never advance it.
An empty diff needs no review. A manual rerun requests a full review.

Selected boundary paths, binary or mode changes, large inputs and inconclusive
decisions request full review. Otherwise Haiku 5.5 classifies the impact of
the unreviewed changes with the full PR file inventory. Only an explicit
`none` suppresses review. Metrics identify this policy as `security-impact-v2`.

Opus 5.6 receives the full PR diff in a single structured request with up to
24 lines of surrounding context per hunk. Larger diffs use standard Git context.
Inputs above 350,000 bytes get a token preflight. Above 440,000 input tokens,
review fails visibly for manual attention. The output limit is 8,192 tokens.
The reviewer cannot inspect unchanged files, execute code or invoke tools.

The read-only job runs pinned scripts outside the source checkout. It keeps
structured results for seven days and usage metrics for 30. A separate job
checks out only the trusted publisher and retrieves the exact result artifact.
It verifies the revision, validates paths against all pages of the PR file list
and anchors comments on added lines. Findings without a matching line appear
in the review summary. Model prose is rendered as inert text. Only a COMMENT
review is permitted. Treat its contents as untrusted advice.

## Compare decisions

Through January 7, 2027 at 21:30 UTC the read-only comparison workflows record
Luna decisions for eligible inputs up to 148,000 bytes. For inputs up to 12,000
bytes Astra 6.3 samples 25% of disagreements and 5% of agreements. Both record
votes and usage by run, attempt and head. Neither can post comments or change
routing. Missing results supply no vote.

During the same pilot, 5% of whole-PR skips up to 32,000 bytes get a silent
Opus audit. The repository variable `SECURITY_REVIEW_SHADOW=true` audits all
model skips independently of the pilot. Compare only matched revisions, report
sampling rates and missing results, and count human-confirmed unique issues.
Reconcile usage estimates with provider billing including interrupted calls.

## Maintenance

Run `make test` against synthetic Git histories and stubbed service responses.
Pin the helper revision in both reusable workflows, then pin their revision
in the ruleset entrypoint. Publish and verify the three revisions before
updating only the workflow ref and SHA of the advisory ruleset.
