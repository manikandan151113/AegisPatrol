---
name: phase-delivery
description: Standardized 13-step engineering lifecycle for delivering each AegisPatrol Person B phase safely.
---

# Phase Delivery Skill

Follow these 13 steps in order for every phase (`B1` through `B5`):

1. **Inspect existing implementation:** Check `git status`, active branch (`feature/investigation-engine`), and existing files in `backend/` and `tests/`.
2. **Read relevant specifications:** Review `project-context/` (`03`, `04`, `05`, `06`, `07`, `08`, `10`, `12`) and `.agents/rules/person-b-security.md`.
3. **Identify dependencies & boundaries:** List required Python packages and integration points with Person A (`backend/schemas/`) and Person C (`backend/orchestration/`).
4. **Prepare implementation plan:** Define modules, Pydantic models, error types, and test cases before coding.
5. **Write tests:** Create unit, security, and local-mock-server tests covering normal, edge, and failure paths.
6. **Implement smallest coherent feature:** Build modular, typed code strictly within Person B's owned directories.
7. **Run tests:** Execute `pytest` and record exact pass/fail/skip counts.
8. **Fix defects:** Diagnose root causes, fix underlying bugs, and re-run affected + regression tests.
9. **Run security checks:** Execute SSRF, redirect, path-traversal, and static/type checks.
10. **Inspect Git diff:** Verify no unrelated Person A/C files or secrets/real data were modified.
11. **Update documentation:** Update `docs/development/PERSON_B_*.md` and `docs/reports/PERSON_B_PHASE_*_REPORT.md`.
12. **Produce completion report:** Summarize implemented features, exact test outputs, limitations, and integration notes.
13. **Wait for approval:** Do **not** start the next phase, push, or merge without explicit user approval.
