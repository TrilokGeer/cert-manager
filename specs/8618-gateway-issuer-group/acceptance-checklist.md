# Acceptance checklist

## Requirements completeness
- [x] The bug scenario from issue #8618 is represented (see FR-4 test oracle).
- [x] Built-in `cluster-issuer` behavior is specified (FR-1 with file path and line number references).
- [x] Built-in `issuer` behavior is specified (FR-2 with explicit annotation combinations).
- [x] Explicit external issuer group preservation is specified (FR-3 with concrete example).

## Specification precision
- [x] The spec identifies the exact file and function containing the bug (`pkg/controller/certificate-shim/sync.go:865-898`, `issuerForIngressLike()`).
- [x] The spec references the authoritative type definition for default behavior (`pkg/apis/meta/v1/types.go:52-63`).
- [x] The spec includes concrete test oracles (references to existing test expectations at `sync_test.go:2301-2304`).
- [x] The spec distinguishes between omitted group (`""`) vs explicit group (`custom.example.com`).

## Implementation quality
- [x] The planned fix is minimal (scoped to `issuerForIngressLike()` function only).
- [x] The plan avoids unrelated refactors (explicitly excludes Ingress-shim changes).
- [x] Test coverage includes a reproducer (regression test in Test plan section).
- [x] Test coverage includes a non-regression case for external groups (external issuer test in Test plan section).
- [x] The spec identifies two fix approaches (safest vs alternative) with blast radius validation steps.

## PR readiness
- [x] Root cause is explained (Root cause analysis section with line-by-line breakdown).
- [x] Test evidence is summarized (Test plan section with concrete test case code).
- [x] Risk is documented (Blast radius validation section identifies areas to verify).
- [x] The PR references issue #8618 (spec title and summary).
