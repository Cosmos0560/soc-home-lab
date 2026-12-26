# Sigma rules

One rule per file, `<technique>_<what>.yml` (PLAN.md Phase 3). Checked by `sigma check` and
`python -m soclab check`. Converted output lives in `conversions/` and is never edited by hand. After a change to
a rule, a pipeline or a pySigma version, run `python -m soclab convert` and commit the result.

`status: experimental` means that no lab run has tested the rule yet.
