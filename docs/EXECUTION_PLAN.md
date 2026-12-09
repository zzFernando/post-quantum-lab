# Execution plan

Read this plan and PROJECT_STATE.md before resuming. Keep collection evidence separate from source control. Update both files at significant milestones.

| Milestone | Action and release gate |
| --- | --- |
| v0.2 Network impact | Preserve the audited checkout throughout collection. Verify all 12 sessions and captures, report missingness and precision, document findings, run regression and current-head CI, then merge PR #2 and tag v0.2.0. |
| v0.3 Microbenchmarks | Develop on a separate branch while v0.2 collects. Verify native algorithms and outputs, measure independent batches on CI or another machine, retain raw evidence, and review the milestone PR before release. |
| v0.4 Signatures | Compare standardized native signatures with documented parameter sets, validate positive and negative verification, and release after reviewed measurements and CI. |
| v0.5 Readiness | Implement local and explicitly authorized TLS inventory and migration reporting. Test, audit, and release. |
| v0.6 Dashboard | Present only measured data, including uncertainty and filters. Verify accessibility, reproducibility links, and GitHub Pages behavior before release. |
| v1.0 Review and publication | Resolve high-severity issues, replicate where hardware is available, consolidate the report and datasets, prepare external drafts, and release on GitHub after all scientific and engineering gates pass. |

Run computational work on CI while the desktop collects the registered network study. Keep milestone branches stacked as needed and defer merges until their prerequisites pass. External social, publishing, and company channels require separate authorization.
