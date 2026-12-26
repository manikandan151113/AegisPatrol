# 08 — Evidence Requirements

## Purpose
Defines how AegisPatrol collects, hashes, stores, and links evidence artifacts to cyber patrolling findings.

## Ownership
- `backend/evidence/` — Person B (coordinated with Person A for database linkage and Person C for UI rendering).

## Core Principles
- Every finding and risk factor should reference an immutable evidence identifier when applicable.
- Store cryptographic hashes (e.g., SHA-256) and collection timestamps with each artifact.
- Keep raw artifacts inside `evidence/` locally; `evidence/*` is gitignored except `evidence/.gitkeep`.
- Never commit real captured evidence to Git.

## Status
Initialized specification placeholder — define metadata schema, retention policy, and verification format.
