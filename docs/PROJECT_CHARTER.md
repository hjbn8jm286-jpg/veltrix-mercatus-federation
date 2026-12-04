# PROJECT CHARTER — Veltrix Federation

**Status:** Phase 0 approved for initialization only  
**Motto:** Sovereign by Design. Connected by Choice.  
**Date:** 2026-11-29

## Mission

Build an open, recursive, highly autonomous, independently deployable **digital communications federation**. Humans, AI agents, devices, applications, operating systems, and organizations share a unified communication fabric — without requiring a single vendor control plane.

Veltrix Mail is a **native mail application** of the federation, not the sole core of the project.

## Non-goals (Phase 0)

- Not a traditional email client rewrite.
- Not a centralized IM clone.
- Not replacing Veltrix Bridge / MedCore / Veltrix Native Kernel.
- No domain purchases, public DNS changes, or public port exposure.
- No Phase 1+ feature implementation without explicit user authorization.

## Dual-track (双鹰)

1. **Preserve** Veltrix Bridge (orchestration + AOS shell).
2. **Independently develop** Veltrix Federation (this repo).
3. Converge later via Bridge adapters — never by overwriting Bridge.

## Irreversible design principles

See charter section 7 of the Phase 0 mandate (official server non-requirement, domain isolation, no parent decrypt by default, migratable identity, auditable/revocable cross-domain grants, AI budget/permission hard limits, mail≠shell, DNS≠crypto identity, no “disable security for compatibility”).

## Success for Phase 0

Independent repo + real audit + architecture/VCP draft + minimal localhost core with health checks and real tests — then **stop for review**.
