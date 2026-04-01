# Implementation Plan

## Goal
Deliver a minimal bug fix for cert-manager issue #8618 that corrects `issuerRef.group` when Certificates are generated from Gateway annotations.

## Technical approach

### Phase 1 — Confirm root cause
- Reproduce the bug with an existing unit or integration test if possible.
- Trace annotation parsing through Gateway shim code into Certificate generation.
- Determine whether the wrong value originates from:
  - annotation parsing
  - normalization/defaulting
  - Gateway-specific certificate materialization

### Phase 2 — Implement minimal normalization fix
- If the bug is in Gateway-specific translation, normalize built-in issuer groups there.
- If the bug is in shared logic and affects Gateway only through that shared path, apply the smallest shared fix and validate adjacent flows.
- Prefer using existing constants or helpers for the cert-manager API group rather than string duplication.

### Phase 3 — Add regression coverage
Add tests for:
1. Gateway + `cert-manager.io/cluster-issuer` -> no `cert-manager` group emitted
2. Gateway + `cert-manager.io/issuer` -> no `cert-manager` group emitted
3. Gateway + explicit external issuer group -> exact group preserved

### Phase 4 — Validate and prepare PR
- Run focused unit tests first.
- Run any relevant package tests for certificate-shim and gateway-related paths.
- Prepare a concise PR description tied to the bug report.

## Technical constraints
- Keep public annotation semantics unchanged.
- Preserve compatibility for external issuers.
- Avoid changing helm defaults or docs unless clearly necessary for correctness.

## Data model / API impact
No CRD schema change expected.
No API version change expected.
No new configuration expected.

## Risks

### Risk 1
Fixing shared logic may affect Ingress behavior.
**Mitigation:** add focused tests around both Gateway and any touched shared code.

### Risk 2
Omitting group vs setting `cert-manager.io` may have slightly different serialization behavior in tests.
**Mitigation:** assert the behavior chosen by current cert-manager conventions and admission validity.

### Risk 3
External issuer support could be regressed by over-normalization.
**Mitigation:** explicit regression test for a non-default group.

## Likely touched files
These are placeholders until verified in the local clone:

- `pkg/controller/certificate-shim/...` production code
- `pkg/controller/certificate-shim/..._test.go` unit tests
- possibly helper or metadata packages if shared parsing is involved

## Test strategy
- Start with package-level tests nearest to Gateway certificate-shim logic.
- Add a reproducer test that demonstrates the pre-fix failure shape.
- Add a guard test proving external group preservation.

## Exit criteria
- Root cause identified in code comments or PR description.
- Regression test added.
- Focused tests pass.
- PR summary is ready.
