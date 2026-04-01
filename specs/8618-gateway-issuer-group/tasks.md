# Task Breakdown

## Phase 1 — Repo discovery
- [ ] T001 Search the repository for Gateway annotation handling code and record actual file paths in `research.md`.
- [ ] T002 Identify the exact function that translates Gateway annotations into Certificate `issuerRef` fields.
- [ ] T003 Identify existing tests that already cover Gateway-generated Certificates.

## Phase 2 — Reproduce the bug with tests
- [ ] T004 Add or extend a test for a Gateway annotated with `cert-manager.io/cluster-issuer`.
- [ ] T005 Verify the pre-fix test fails because `issuerRef.group` becomes `cert-manager` or otherwise violates expected output.
- [ ] T006 Add a second test for `cert-manager.io/issuer` built-in behavior if coverage is missing.
- [ ] T007 Add a preservation test for an explicit external issuer group.

## Phase 3 — Implement the fix
- [ ] T008 Patch the narrowest code path that emits the wrong group.
- [ ] T009 Use existing constants/helpers for the cert-manager API group when available.
- [ ] T010 Ensure the patch does not rewrite explicit non-default issuer groups.

## Phase 4 — Validate
- [ ] T011 Run focused unit tests for the touched package(s).
- [ ] T012 Run any adjacent certificate-shim or gateway-related tests needed to reduce regression risk.
- [ ] T013 Update `quickstart.md` with the exact commands used to validate locally.

## Phase 5 — Prepare PR
- [ ] T014 Write a PR summary covering root cause, fix, tests, and risk.
- [ ] T015 Include `Fixes #8618` in the PR body if appropriate for the maintainer workflow.

## Parallelization hints
- T001 to T003 can be done first.
- T004, T006, and T007 can be prepared in parallel after discovery.
- T014 can begin once T008 to T012 are complete.
