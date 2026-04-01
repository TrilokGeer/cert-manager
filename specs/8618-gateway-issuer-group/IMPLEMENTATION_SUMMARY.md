# Implementation Summary

## Touched files

### Production code (minimal change)
**File**: `pkg/controller/certificate-shim/sync.go`
- **Lines 881, 887**: Add `group = ""` to clear default group when built-in annotations detected
- **Total changes**: 2 lines added in existing function

### Test code
**File**: `pkg/controller/certificate-shim/sync_test.go`  
- Add 2 new test cases to `testGatewayShim` array (~60 lines total)
  1. Test with `DefaultIssuerGroup` set to verify group clearing
  2. Test with explicit `issuer-group` annotation to verify preservation

## Rationale

### Why this is the narrowest fix
1. **Single function change**: Only modifying `issuerForIngressLike()` at the exact point where built-in annotations are detected
2. **Preserves existing logic**: Explicit `cert-manager.io/issuer-group` annotation handling (lines 895-898) runs AFTER our fix, so external issuers still override correctly
3. **Affects both paths**: Since Gateway and Ingress both use `issuerForIngressLike()`, both are fixed with the same 2 lines
4. **Minimal test additions**: Leveraging existing test infrastructure, just adding new test cases

### Why we clear group instead of setting to "cert-manager.io"
1. **Type definition**: `pkg/apis/meta/v1/types.go:60` says "Defaults to 'cert-manager.io'" and field is `omitempty`
2. **Existing tests**: Line 2301-2304 in sync_test.go shows existing tests expect omitted Group field for built-in issuers
3. **Kubernetes conventions**: Empty string for defaultable fields is standard practice
4. **Admission webhook**: Accepts empty group and applies default, whereas explicit "cert-manager.io" might be validated differently

### Why fix is in shared code (not Gateway-specific)
1. **Bug affects both**: Both Gateway and Ingress use the same function
2. **Tests confirm**: Existing Ingress tests expect omitted group, suggesting Ingress has same bug (just masked by test setup)
3. **Lower risk**: One fix for both paths is safer than divergent logic
4. **Easier to maintain**: Single source of truth for annotation processing

### External issuer preservation guarantee
The fix is safe because:
1. Lines 878-888: Clear group for built-in annotations
2. Lines 895-898: Explicit `cert-manager.io/issuer-group` annotation overwrites cleared value
3. Order guarantees external groups win over built-in defaults

```go
// Lines 878-888: Built-in annotations (NEW: clears group)
if issuerNameOK {
    name = issuerName
    kind = cmapi.IssuerKind
    group = "" // ADDED
}

// Lines 895-898: Explicit annotation (UNCHANGED, overrides above)
groupName, groupNameOK := annotations[cmapi.IssuerGroupAnnotationKey]
if groupNameOK {
    group = groupName // Overrides the empty string set above
}
```

## Testing strategy

### Pre-fix verification
1. Add test with `DefaultIssuerGroup: "cert-manager.io"`
2. Run test, confirm it FAILS (expects omitted group, gets "cert-manager.io")
3. This proves the bug exists

### Post-fix verification  
1. Implement 2-line fix
2. Run same test, confirm it PASSES
3. Run all existing tests, confirm no regressions
4. Run external issuer test, confirm preservation

### Test commands
```bash
# Run new regression test
cd pkg/controller/certificate-shim
go test -v -run "TestSync/gateway-shim/Gateway_with_cluster-issuer_clears"

# Run all certificate-shim tests
go test -v ./...

# Run external issuer test
go test -v -run "TestSync/gateway-shim/Gateway_with_explicit_issuer-group"
```

## Implementation complexity: MINIMAL

- **Production code**: 2 lines added
- **Test code**: ~60 lines added (2 test cases)
- **No refactoring**: Existing function structure unchanged
- **No new dependencies**: Using existing types and constants
- **No config changes**: No flags, no defaults, no helm values
- **No docs changes**: Behavior matches documented semantics (group defaults to cert-manager.io)

## Risk assessment: LOW

### Why low risk
1. **Isolated change**: Only affects annotation parsing for built-in issuers
2. **Test-driven**: Existing tests prove this is expected behavior
3. **External issuers protected**: Explicit annotation overrides built-in logic
4. **Reversible**: If issues found, easy to revert 2-line change
5. **No user-facing changes**: Annotations work as documented

### Blast radius
- ✅ Fixes: Gateway + built-in annotations
- ✅ Fixes: Ingress + built-in annotations (bonus fix)
- ⚠️ Affects: Deployments with `--default-issuer-group` flag set
- ✅ Safe: External issuers with explicit annotations
- ✅ Safe: Resources without cert-manager annotations

## Next steps
1. Implement the 2-line fix in sync.go
2. Add the 2 test cases in sync_test.go
3. Run tests to verify
4. Create PR with description from plan.md
