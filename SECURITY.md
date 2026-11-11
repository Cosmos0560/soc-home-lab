# Security policy

## Reporting a problem

Use **GitHub private vulnerability reporting**: on the repository page open the **Security** tab
and choose **Report a vulnerability**. The report stays private until it is resolved. There is no
other reporting channel; no address is published for this project.

Please report especially:

- anything in `evidence/`, `docs/` or the Git history that identifies a person, a host outside
  the lab, or a network outside `10.10.56.0/24`;
- a credential, key or token anywhere in the repository or its history;
- a runbook step that would expose a lab VM beyond the isolated lab network.

Never put a real secret in a report, an issue or a pull request.

## Scope

This repository holds detection content, lab runbooks and sanitized lab evidence. The lab
credentials are single-use values that exist only inside the owner's isolated lab and are never
committed. The evidence handling rules are in [PLAN.md](PLAN.md), section 2 (threat model).

This is a personal portfolio project maintained in spare time; there is no guaranteed response
time and no bug bounty.
