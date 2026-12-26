# 06 — Database Schema

## Purpose
Defines the local-first SQLite schema for complaints, extracted entities, investigations, evidence metadata, and risk assessments.

## Ownership
- `backend/database/` — Person A
- Schema changes affecting investigation or evidence references must be coordinated with Person B and Person C.

## Hygiene Rules
- Actual `.db`, `.sqlite`, and `.sqlite3` files are gitignored and must never be committed.
- Track schema definitions and migrations in source control only.
- Keep synthetic seed data in `data/synthetic/` or `data/fixtures/`.

## Status
Initialized specification placeholder — define tables, foreign keys, indexes, and retention rules before implementation.
