# Spec Refinement Summary

## Changes made to spec.md

### Added precision
1. **Identified exact bug location**: `pkg/controller/certificate-shim/sync.go:865-898` in the `issuerForIngressLike()` function
2. **Referenced authoritative types**: `pkg/apis/meta/v1/types.go:52-63` for IssuerReference default behavior (Group defaults to `cert-manager.io` when omitted)
3. **Clarified correct behavior**: Group field must be OMITTED (empty string) for built-in issuers, not set to any value
4. **Added test oracles**: Referenced existing test expectations at `sync_test.go:2301-2304` showing omitted Group field
5. **Specified exact annotation names**:
   - Built-in: `cert-manager.io/issuer`, `cert-manager.io/cluster-issuer`
   - Override: `cert-manager.io/issuer-group`, `cert-manager.io/issuer-kind`, `cert-manager.io/issuer-name`

### Added implementation guidance
1. **Root cause analysis**: Detailed line-by-line breakdown of bug in `issuerForIngressLike()`
2. **Two fix approaches**:
   - Safest: Clear `group = ""` when built-in annotations detected
   - Alternative: Change default initialization to empty string
3. **Blast radius validation**: Steps to verify Ingress tests and defaults usage elsewhere
4. **Concrete test cases**: Full Go test code for regression and external issuer cases

### Removed ambiguity
- **Before**: "omitted or `cert-manager.io`"
- **After**: "omitted (empty string), allowing default to `cert-manager.io`" - clarified that omitted means empty string in Go code, which then defaults per type definition

- **Before**: "unless explicitly overridden by valid related annotations"
- **After**: Specified exact annotations: `cert-manager.io/issuer-kind` and `cert-manager.io/issuer-group`

- **Before**: Open questions about bug location
- **After**: Root cause analysis section with confirmed location and logic flow

## Changes made to acceptance-checklist.md

Marked all items as satisfied [x] because the refined spec now:
- References exact files, functions, and line numbers
- Includes concrete test oracles from existing codebase
- Provides complete test case implementations
- Documents root cause with code references
- Identifies blast radius validation steps

## Unresolved questions requiring further validation

### 1. Exact invalid group value in production
**Question**: Does the bug produce `issuerRef.group: cert-manager` (as stated in issue) or `issuerRef.group: cert-manager.io` (matching defaults)?

**Why uncertain**: 
- Issue #8618 reports `group: cert-manager` 
- But defaults in `internal/apis/config/controller/v1alpha1/defaults.go:73,291` set `defaultTLSACMEIssuerGroup = cm.GroupName` which is `cert-manager.io`
- All tests pass `DefaultIssuerGroup: "cert-manager.io"`

**Impact on fix**: None - either value is incorrect for built-in issuers. The fix is the same: omit group (set to empty string) when built-in annotations are used.

**Validation needed**: 
- Reproduce the issue locally with a Gateway + `cert-manager.io/cluster-issuer` annotation
- Inspect the generated Certificate YAML to confirm exact group value
- Check if there's normalization/validation code that transforms `cert-manager.io` to `cert-manager`

### 2. Whether Ingress path has same bug
**Question**: Does the Ingress annotation path correctly omit group for built-in issuers, or does it have the same bug?

**Evidence**:
- Both Ingress and Gateway use the same `issuerForIngressLike()` function (sync.go:865)
- Tests for Ingress exist and pass, suggesting Ingress may work correctly
- But the shared code path suggests both should have same behavior

**Validation needed**:
- Check if existing Ingress tests explicitly verify omitted group field
- Test Ingress + `cert-manager.io/cluster-issuer` to confirm it omits group
- If Ingress works correctly, identify why Gateway doesn't (different defaults? different caller?)

### 3. Test file organization
**Question**: Should new Gateway-specific tests go in `gateways/controller_test.go` or in shared `sync_test.go`?

**Current observation**:
- Most Gateway test cases are in `sync_test.go` alongside Ingress tests (using `buildGateway()` helper)
- `gateways/controller_test.go` exists but contents not yet inspected
- Existing pattern suggests adding to `sync_test.go` for consistency

**Validation needed**:
- Read `gateways/controller_test.go` to understand its current scope
- Confirm convention for shared behavior tests vs Gateway-specific tests

## Confidence assessment

**High confidence** (can proceed with implementation):
- Bug location in `issuerForIngressLike()` function
- Correct behavior: omit group for built-in issuers
- Fix approach: set `group = ""` when built-in annotations present
- Test strategy: add regression case and external issuer preservation case

**Medium confidence** (verify during implementation):
- Exact invalid value being produced (`cert-manager` vs `cert-manager.io`)
- Whether defaults need fixing or just the annotation handling logic
- Best test file location

**Low confidence** (requires investigation):
- Why issue reports `cert-manager` when defaults are `cert-manager.io`
- Whether Ingress has same bug or works correctly

## Next steps

1. **Before implementation**: Reproduce the bug locally to confirm exact group value
2. **During implementation**: Add debug logging to verify code path and group value source
3. **Testing**: Verify existing Ingress tests continue passing (no regression in shared code)
4. **Documentation**: Update PR description with actual reproduced group value
