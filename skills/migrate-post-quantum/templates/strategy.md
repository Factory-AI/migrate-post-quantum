# Strategy: `<organization>`

Written from the interview on `<date>` with `<who answered>` (or provided as a policy file). The run follows this file. Anything left blank uses the safe default named in brackets.

## Scope

| Area | In or out | What is in it | Notes |
|---|---|---|---|
| Product | `<in>` | | |
| Build and release | `<in>` | | |
| Cloud infrastructure | `<in>` | | |
| Corporate systems | `<in>` | | |
| Vendors | `<in>` | | |

[Default: everything the agent can reach.]

## Data that must stay confidential for years

| Data | Where it lives or travels | How long it must stay confidential |
|---|---|---|
| | | |

[Default: taken from documentation where it exists, otherwise recorded as unknown.]

## Compliance and deadlines

`<Regulations, customer commitments or contract terms that set a date or a required algorithm, with the source. Or "none named".>`

## Access

- Read-only credentials and connectors the agent may use: `<names, never secrets>` [Default: whatever is already present in the environment.]
- Live observation: `<off | on | on except these systems>` [Default: off.]
- Local builds and runs (area G): `<off (static only) | on>` [Default: off (static only).]

## Vendors that matter most

`<Names, and why: the data they hold or carry.>` [Default: ranked by the audit from what it finds.]

## Remediation

- Delivery: `<audit only | ask after the report>` [Default: ask after the report. The agent always stops after the report before opening any pull request.]
- Pull request mode: `<draft | ready for review>` [Default: draft.]
- Pull request follow-up: `<open and hand off | stay until merged or closed>` [Default: open and hand off.]
- Repository conventions the pull requests must follow: `<reviewers, branch naming, anything not in the repository's own contribution guide>`
- Tracker for human tasks: `<name, or "list them in the plan only">` [Default: the plan only.]

## Risk tolerance

- Threat profile: `<accelerated | harvest-first>` [Default: accelerated.]
- Hybrid or pure post-quantum where both are possible: `<hybrid first | pure where supported>` [Default: hybrid first.]
- Dependency and runtime upgrades needed to reach a target: `<fine | ask first for major versions>` [Default: fine, one upgrade per pull request.]
- Audit path: `<work list | thorough: quick, standard or deep>` [Default: work list, about 35 minutes per codebase. Thorough reads more and costs more.]
- Ranking: `<default | smaller_keys_first>` [Default: default. "Smaller keys first" only breaks ties inside a severity band.]
