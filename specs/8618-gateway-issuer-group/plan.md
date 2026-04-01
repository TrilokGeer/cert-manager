# Implementation Plan

## Goal
Deliver a minimal bug fix for cert-manager issue #8618 that clears `issuerRef.group` when Certificates are generated from Gateway or Ingress resources with built-in cert-manager issuer annotations.

## Root cause (confirmed)
The `issuerForIngressLike()` function at `pkg/controller/certificate-shim/sync.go:865-924` sets the correct `kind` when built-in annotations are detected but fails to clear the `group` field, leaving it as whatever was in `defaults.DefaultIssuerGroup`. For built-in issuers, the group should be empty string (omitted) to allow the IssuerReference type to default to `cert-manager.io`.

## Implementation steps

### Step 1 — Add regression test (pre-fix, should fail)
**File**: `pkg/controller/certificate-shim/sync_test.go`

Add test case to `testGatewayShim` that sets `DefaultIssuerGroup` to verify the fix:

```go
{
    Name: "Gateway with cluster-issuer clears default group",
    Issuer: acmeClusterIssuer,
    DefaultIssuerGroup: "cert-manager.io", // Simulate production default
    IngressLike: buildGateway("gw", gen.DefaultTestNamespace, map[string]string{
        cmapi.IngressClusterIssuerNameAnnotationKey: "my-issuer",
    }),
    // ... Gateway spec with listener ...
    ExpectedCreate: []*cmapi.Certificate{
        {
            Spec: cmapi.CertificateSpec{
                IssuerRef: cmmeta.IssuerReference{
                    Name: "my-issuer",
                    Kind: "ClusterIssuer",
                    // Group omitted (empty string)
                },
            },
        },
    },
}
```

Add test case for external issuer preservation:

```go
{
    Name: "Gateway with explicit issuer-group preserves custom group",
    IngressLike: buildGateway("gw", gen.DefaultTestNamespace, map[string]string{
        cmapi.IssuerNameAnnotationKey:  "custom-issuer",
        cmapi.IssuerKindAnnotationKey:  "CustomIssuer",
        cmapi.IssuerGroupAnnotationKey: "custom.example.com",
    }),
    ExpectedCreate: []*cmapi.Certificate{
        {
            Spec: cmapi.CertificateSpec{
                IssuerRef: cmmeta.IssuerReference{
                    Name:  "custom-issuer",
                    Kind:  "CustomIssuer",
                    Group: "custom.example.com", // Preserved exactly
                },
            },
        },
    },
}
```

**Verification**: Run test, confirm it fails with group mismatch

```bash
cd pkg/controller/certificate-shim
go test -v -run "TestSync/gateway-shim/Gateway_with_cluster-issuer_clears_default_group"
```

### Step 2 — Implement fix
**File**: `pkg/controller/certificate-shim/sync.go`
**Lines**: 878-888

Add `group = ""` when built-in annotations are detected:

```go
issuerName, issuerNameOK := annotations[cmapi.IngressIssuerNameAnnotationKey]
if issuerNameOK {
    name = issuerName
    kind = cmapi.IssuerKind
    group = "" // Clear group for built-in issuer
}

clusterIssuerName, clusterIssuerNameOK := annotations[cmapi.IngressClusterIssuerNameAnnotationKey]
if clusterIssuerNameOK {
    name = clusterIssuerName
    kind = cmapi.ClusterIssuerKind
    group = "" // Clear group for built-in cluster issuer
}
```

**Rationale**: 
- Explicit `cert-manager.io/issuer-group` annotation (lines 895-898) still overrides the cleared value
- External issuers remain unaffected
- Both Ingress and Gateway use same function, both get fixed

### Step 3 — Verify tests pass
Run all certificate-shim tests:

```bash
cd pkg/controller/certificate-shim
go test -v ./...
```

Expected results:
- New regression test passes
- Existing Gateway tests pass (already expect omitted group)
- Existing Ingress tests pass (already expect omitted group)
- External issuer test passes (explicit group preserved)

### Step 4 — Add test to TestIssuerForIngress (optional but recommended)
**File**: `pkg/controller/certificate-shim/sync_test.go:3953-4070`

Add test case to unit test the function directly:

```go
{
    Ingress: buildIngress("name", "namespace", map[string]string{
        cmapi.IngressClusterIssuerNameAnnotationKey: "my-issuer",
    }),
    DefaultGroup:  "cert-manager.io",
    ExpectedName:  "my-issuer",
    ExpectedKind:  "ClusterIssuer",
    ExpectedGroup: "", // Should be cleared
},
```

### Step 5 — Prepare PR
**Title**: `fix: clear issuerRef.group for built-in Gateway/Ingress annotations`

**Description**:
```markdown
Fixes #8618

## Root cause
When processing `cert-manager.io/issuer` or `cert-manager.io/cluster-issuer` annotations, the `issuerForIngressLike()` function correctly sets the issuer kind but fails to clear the group field. This leaves the group set to whatever value was in `--default-issuer-group`, which is incorrect for built-in cert-manager issuers.

## Fix
Clear `group = ""` when built-in issuer annotations are detected. The empty group field allows `IssuerReference` to default to `cert-manager.io` per the type definition.

## Testing
- Added regression test with non-empty `DefaultIssuerGroup` 
- Added test for external issuer group preservation
- All existing tests pass

## Blast radius
- Affects both Gateway and Ingress resources using built-in annotations
- External issuers with explicit `cert-manager.io/issuer-group` annotation are unaffected
- Existing behavior is preserved (tests already expected omitted group)
```

## Files to modify

### Production code (1 file, 2 lines changed)
- `pkg/controller/certificate-shim/sync.go:881,887` — Add `group = ""` in two locations

### Tests (1 file, ~60 lines added)
- `pkg/controller/certificate-shim/sync_test.go` — Add 2 test cases to `testGatewayShim`

## Testing strategy

### Unit tests
```bash
cd pkg/controller/certificate-shim
go test -v ./...
```

### Integration tests (if needed)
```bash
make verify
```

## Risks and mitigations

### Risk 1: Affects Ingress behavior
**Mitigation**: Existing Ingress tests already expect omitted group (verified at line 2301-2304). Fix aligns production with test expectations.

### Risk 2: External issuers regressed
**Mitigation**: Explicit `cert-manager.io/issuer-group` annotation overrides cleared value (lines 895-898 run after clearing). New test verifies preservation.

### Risk 3: Serialization differences
**Mitigation**: Empty string is the correct Go representation for omitted JSON field with `omitempty` tag. Matches IssuerReference type definition.

## Exit criteria
- [x] Root cause identified and documented
- [ ] Regression test added (fails before fix)
- [ ] Fix implemented (2 lines)
- [ ] All tests pass
- [ ] External issuer test added and passes
- [ ] PR description ready
