# 11 — Git Workflow

## Branch Structure

| Branch | Owner | Purpose |
| --- | --- | --- |
| `main` | Protected (Release) | Stable and verified application |
| `feature/intelligence-engine` | Person A | Core intelligence, database, core API, shared schemas |
| `feature/investigation-engine` | Person B | Website investigation and evidence collection |
| `integration/mainline` | Person C | Integration, frontend, orchestration, QA |

All working branches originate from the initial `main` commit.

## Workflow Rules
1. Never develop features directly on `main`.
2. Commit and push only to your owned branch.
3. Open a Pull Request (using `.github/pull_request_template.md`) to integrate into `integration/mainline`.
4. After end-to-end verification and QA, open a Pull Request from `integration/mainline` to `main`.
5. Never force-push or rewrite shared Git history.
6. Do not create unnecessary branches.

## Recommended GitHub Settings
- Protect `main` against direct pushes and force-pushes.
- Require pull request reviews before merging into `main`.
- Require GitHub Actions CI (`tests.yml`) to pass before merging.
