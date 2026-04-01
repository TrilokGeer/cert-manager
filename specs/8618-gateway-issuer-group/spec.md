# Feature Specification: Fix incorrect issuerRef.group for Gateway-annotation generated Certificates

**Feature Branch**: `8618-gateway-issuer-group`
**Type**: Bug fix
**Area**: certificate-shim / Gateway API annotations

## Summary
When cert-manager generates a `Certificate` from a `Gateway` resource annotated with built-in issuer annotations, the resulting `Certificate.spec.issuerRef.group` must not be set to `cert-manager`. The generated value must either be omitted when default semantics apply or be `cert-manager.io` when a concrete group value is required.

## Problem statement
The current Gateway annotation path emits an invalid issuer group string for built-in cert-manager issuers. This causes admission rejection and prevents certificate issuance for otherwise valid Gateway resources.

## Goals
1. Fix the generated `Certificate` so built-in Gateway issuer annotations do not produce `issuerRef.group: cert-manager`.
2. Preserve valid behavior for external issuer groups when users explicitly specify group annotations.
3. Cover the regression with automated tests.
4. Keep the fix minimal and low risk.

## Non-goals
- Redesign annotation semantics.
- Add new user-facing annotations.
- Change unrelated ingress-shim logic unless shared parsing is proven to be the source of the bug.
- Broaden the patch into a general refactor of certificate-shim.

## User stories

### User story 1
As a cluster operator using Gateway API annotations with `cert-manager.io/cluster-issuer`, I want cert-manager to generate a valid `Certificate`, so certificate issuance succeeds without manual edits.

### User story 2
As a maintainer, I want regression tests for built-in Gateway issuer annotations, so future changes do not reintroduce the wrong issuer group.

### User story 3
As a user of external issuers, I want explicit non-default issuer groups to remain intact, so the bug fix does not break extension issuers.

## Functional requirements

### FR-1 Built-in cluster issuer annotation
Given a Gateway annotated with `cert-manager.io/cluster-issuer: <name>`, the generated Certificate MUST use:
- `issuerRef.name = <name>`
- `issuerRef.kind = ClusterIssuer`
- `issuerRef.group` omitted or `cert-manager.io`

### FR-2 Built-in namespaced issuer annotation
Given a Gateway annotated with `cert-manager.io/issuer: <name>`, the generated Certificate MUST use:
- `issuerRef.name = <name>`
- `issuerRef.kind = Issuer` unless explicitly overridden by valid related annotations
- `issuerRef.group` omitted or `cert-manager.io`

### FR-3 Explicit external group preservation
Given a Gateway annotated with an explicit issuer group for an out-of-tree issuer, the generated Certificate MUST preserve that explicit group exactly.

### FR-4 No invalid shorthand group
The Gateway annotation path MUST NOT produce `issuerRef.group: cert-manager` for any built-in cert-manager issuer annotation scenario.

### FR-5 Regression tests
The repository MUST include test coverage that fails before the bug fix and passes after it.

## Acceptance criteria
1. The issue reproduction creates a Certificate without `issuerRef.group: cert-manager`.
2. The generated Certificate is accepted by cert-manager validation for the built-in issuer case.
3. At least one automated test covers the `cluster-issuer` Gateway annotation path.
4. At least one automated test covers preservation of an explicit external group.
5. The patch remains scoped to the issue and does not introduce unrelated behavior changes.

## Edge cases
- Explicitly annotated custom issuer groups must win over defaults.
- Empty or absent group should follow existing cert-manager defaults.
- Shared parsing utilities may affect both Ingress and Gateway paths; validate blast radius before changing shared code.

## Open questions to resolve during implementation
1. Is the bug in shared annotation parsing, Gateway-specific adaptation, or Certificate construction?
2. Does the safest fix normalize only built-in aliases, or should the path omit the group entirely for built-in issuers?
3. Which existing tests should be extended versus creating a new regression test?
