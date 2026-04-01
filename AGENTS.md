# AGENTS.md

You are working on cert-manager issue #8618.

## Objective
Fix the Gateway annotation flow so that generated `Certificate.spec.issuerRef.group` is never `cert-manager`.

## Non-goals
- Do not change ingress-shim behavior unless the shared parsing path truly requires it.
- Do not introduce unrelated refactors.
- Do not change public behavior for valid out-of-tree issuer groups.

## Development rules
1. Read `specs/8618-gateway-issuer-group/spec.md` before editing code.
2. Read `plan.md`, `tasks.md`, and `research.md` before implementation.
3. Prefer the smallest safe fix.
4. Add or update tests before or together with code.
5. Keep the patch tightly scoped to the Gateway annotation certificate-shim path.
6. Preserve existing behavior for:
   - `cert-manager.io/issuer`
   - `cert-manager.io/cluster-issuer`
   - explicit issuer kind/group annotations for external issuers
7. Update docs only if behavior or invariants become clearer.
8. Do not invent file paths or APIs; verify against the current repository.

## Definition of done
- Reproduction from issue #8618 no longer produces `issuerRef.group: cert-manager`.
- A test covers the failing case.
- Existing supported annotation combinations still behave correctly.
- PR description explains root cause, fix, tests, and risk.
