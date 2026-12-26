# 01 — Project Overview

## Project Name
**AegisPatrol**

## Tagline
Evidence-Linked, Local-First Agentic AI for NCRP-Driven Cyber Patrolling.

## Problem Statement
Cyber patrolling teams reviewing NCRP-style complaints need a safe, repeatable, local-first way to extract indicators, passively investigate suspicious websites and payment flows, preserve tamper-evident artifacts, and present transparent risk assessments for human officer review.

## Objectives
- **Local-First Privacy:** Keep complaint datasets, SQLite databases, local LLM inference, and evidence artifacts on controlled local infrastructure.
- **Evidence-Linked Findings:** Tie every finding and risk score to SHA-256-verified artifacts and explicit coverage metrics.
- **Safe Passive Investigation:** Enforce strict SSRF, private-IP, redirect, and read-only guardrails.
- **Human-in-the-Loop Governance:** Support officer review and explicit approval; never perform autonomous enforcement.

## Out of Scope / Prohibited Actions
- Active exploitation, credential submission, CAPTCHA bypass, or offensive scanning.
- Autonomous takedowns or external enforcement without human officer approval.
- Inventing official NCRP schemas or payment red-flag definitions (marked `TBD` until official specs are provided).
