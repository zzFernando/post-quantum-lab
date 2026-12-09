# Project state

Read this file with EXECUTION_PLAN.md before resuming. The state below records observed work and open gates.

| Milestone | Current state |
| --- | --- |
| v0.1 | Released at v0.1.0. Audit evidence is tracked and verified. |
| v0.2 | PR #2 is open. Qualification at ea46ab4 passed 16 profiles and 6,400 measured connections. The first campaign attempt stopped at the seventh profile of session 1 on TCP four-tuple reuse. Zero sessions were accepted. The failed attempt remains in the original results directory. The amendment identifies captures using both the tuple and the native attempt's capture window. |
| v0.3 | PR #3 adds the native key-establishment suite. A hosted CI run completed 96,000 native calls and the dataset is retained. Recheck current-head CI and release only after v0.2. |
| v0.4 | PR #4 adds native signature benchmarks. Initial hosted signature CI passed. Preserve actual data and review results and current-head CI before release. |
| v0.5 | PR #5 adds scoped TLS and offline inventory analysis. Review current-head CI and findings before release. |
| v0.6 | Dashboard work is isolated on a dedicated branch. Show incomplete network evidence as unavailable for campaign inference. |
| v1.0 | Review, results synthesis and publication gates remain open. No scientific-completion claim. |

## Immediate actions

1. Verify the v0.2 capture amendment on current-head CI. A regression reproduces the reused tuple case. Local v0.2 regression suite passed with 11 tests.
2. Interactive sudo is required on the Linux desktop for replacement qualification. Follow the capture-identity amendment in audit-v0.2.md. Use the new qualification and campaign directories. Never retry or discard the old attempt silently.
3. Preserve, verify and document the experiment datasets in later milestone PRs. Continue dashboard and report preparation without relying on unavailable campaign findings.
4. Recheck the amended campaign against its registered design and replay all captures after collection. Inspect uncertainty and precision results before merging PR #2.

## Later milestone checkpoints

- v0.3 evidence contains 96,000 timed records in 72 hosted batches. v0.4 evidence contains 3,240 timed records in 54 hosted batches. Both raw archives and dataset metadata are retained.
- The v0.5 local TLS integration now handles the two OpenSSL group reporting forms. The parser correction passed its focused regression.
- PR #6 builds a measurement-driven explorer and has a Chromium filter and mobile-layout test. Tags gate the Pages deployment.
- The consolidated report and external drafts are prepared in the review branch. Their scope still awaits network campaign evidence. No drafts have been published externally.
- The cross-architecture workflow runs native experiments and archive regeneration on x86-64 and ARM64. Inspect the resulting artifact and CI status before claiming cross-architecture validation.


## Replication and release dependency

Both jobs in the cross-architecture review run passed. Each hosted architecture ran 36 key-establishment and 54 signature batches, plus regression tests and archive regeneration. The public replication artifacts and their hashes are retained on this branch. The responsive dashboard browser check passed on PR #6. The pending desktop intervention is the fresh qualification at the amended v0.2 capture revision, followed by the registered study and review. No project milestone has been merged out of order.
