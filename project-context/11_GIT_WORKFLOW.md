# 11 — Git Workflow

## Branch Structure

| Branch | Owner | Purpose |
| --- | --- | --- |
| `main` | Protected (Release) | Stable, verified baseline (protected by GitHub ruleset) |
| `feature/intelligence-engine` | Person A | Intelligence, database, core API, canonical schemas |
| `feature/investigation-engine` | Person B | Passive website investigation, payment analysis, evidence |
| `integration/mainline` | Person C | Orchestration, frontend, integration QA, docs, scripts |

All working branches originate from `main`.

## Workflow Rules
1. Never develop features directly on `main`.
2. Commit and push only to your assigned branch.
3. Coordinate changes to `backend/schemas/` and `project-context/` before merging.
4. Open a Pull Request (using `.github/pull_request_template.md`) to integrate into `integration/mainline`.
5. After end-to-end QA, open a Pull Request from `integration/mainline` to `main`.
6. Never force-push or rewrite shared Git history.
