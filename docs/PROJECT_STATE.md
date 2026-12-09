# Project state

## Current checkpoint

- v0.1.0 is published at merge commit `5ef9822`. The audit dataset is tracked and preserved.
- PR #2 is open at `ea46ab4`. Both checks passed. The measured checkout is separate from new work.
- The separate v0.2 qualification covered all 16 profiles, 6,400 measured attempts and 640 warm-ups, with zero failures. Verified replay covered 256 captures.
- The registered campaign is running under the user's desktop terminal. At recovery, three profiles in session 1 were complete and zero of 12 sessions were complete. The local results manifest is authoritative. An independent local watcher runs verified analysis once all 12 sessions complete and leaves interrupted collection for review.
- Interactive sudo is required to restart the privileged campaign if the desktop run stops. Retain the failed attempt and use the audited retry procedure after inspecting the failure. No retry is currently required.
- v0.3 has collected 96,000 native records on CI and preserves the evidence. Development is isolated on `feature/v0.3-microbenchmarks`, based on the audited v0.2 commit. New measurements and tests should run on GitHub Actions while the desktop campaign is active.

## Next actions

1. Implement and validate v0.3 native operation measurements and export.
2. Check v0.2 progress without running concurrent benchmarks on the desktop. After completion, verify the evidence and document the result before merging or tagging.
3. Continue independent signature, readiness, and dashboard tasks in dedicated branches while preserving release order.

No v0.2 experimental conclusions or precision claims are available yet.
