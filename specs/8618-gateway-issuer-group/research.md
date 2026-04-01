# Research and reconnaissance

## Known facts from the issue
- The bug is specific to Certificates generated from Gateway API annotations.
- The generated `Certificate.spec.issuerRef.group` is reported as `cert-manager` (invalid value).
- The expected value is omitted (empty string), which defaults to `cert-manager.io` per IssuerReference type definition.
- A related helm setting for ingress shim default issuer group does not fix the reported Gateway behavior.

## Verified file paths

### Production code
- **Bug location**: `pkg/controller/certificate-shim/sync.go:865-924`
  - Function: `issuerForIngressLike(defaults controller.IngressShimOptions, ingLike metav1.Object)`
  - Lines 878-888: Sets `kind` for built-in annotations but doesn't clear `group`
  - Line 870: Initializes `group = defaults.DefaultIssuerGroup`
  - Line 895-898: Only overrides group if explicit `cert-manager.io/issuer-group` annotation present

- **Certificate construction**: `pkg/controller/certificate-shim/sync.go:456-460`
  - Directly uses `issuerGroup` from `issuerForIngressLike()` in `IssuerRef`
  - No normalization or validation of group value for built-in issuers

- **Type definition**: `pkg/apis/meta/v1/types.go:52-63`
  - `IssuerReference.Group` field comment: "Defaults to 'cert-manager.io'"
  - Field is `omitempty`, meaning empty string should be used for default semantics

- **Defaults configuration**: `internal/apis/config/controller/v1alpha1/defaults.go:73,290-291`
  - `defaultTLSACMEIssuerGroup = cm.GroupName` (which is `"cert-manager.io"`)
  - Sets `DefaultIssuerGroup = "cert-manager.io"` if not configured

### Test files
- **Primary test file**: `pkg/controller/certificate-shim/sync_test.go`
  - Lines 2246-3949: Contains `testGatewayShim` test suite
  - Line 2301-2304: Existing test expects omitted Group field for cluster-issuer annotation
  - Line 3919: Test uses per-test `DefaultIssuerGroup` value
  - Tests pass because they don't set `DefaultIssuerGroup`, leaving it empty

- **Unit tests for annotation parsing**: `pkg/controller/certificate-shim/sync_test.go:3953-4070`
  - `TestIssuerForIngress` function tests the `issuerForIngressLike()` directly
  - Can be extended to add Gateway-specific test cases

## Confirmed hypotheses

### H1: CONFIRMED
The shared `issuerForIngressLike()` function doesn't clear the group when built-in annotations are detected, leaving whatever value was in `defaults.DefaultIssuerGroup`.

### H2: CONFIRMED  
The function returns the group value directly, which is copied into `Certificate.spec.issuerRef.group` at line 459 with no normalization.

### H3: CONFIRMED
Explicit `cert-manager.io/issuer-group` annotation is preserved (lines 895-898), so external issuers work correctly.

## Root cause

The bug occurs because:
1. `issuerForIngressLike()` initializes group from defaults (line 870)
2. When built-in annotations (`cert-manager.io/issuer` or `cert-manager.io/cluster-issuer`) are detected, it correctly sets `kind` (lines 881, 887) but **fails to clear `group`**
3. The group value (from defaults) is used directly in Certificate construction (line 459)
4. For built-in issuers, the group should be empty string (omitted), allowing IssuerReference to default to `cert-manager.io`

## Why tests pass but production fails

- Tests don't set `DefaultIssuerGroup` in test structs, so it defaults to empty string
- In production, defaults.go sets `DefaultIssuerGroup = "cert-manager.io"`
- The issue reports `"cert-manager"`, suggesting the user may have configured `--default-issuer-group=cert-manager` (invalid shorthand)
- Either way, the fix is the same: clear group when built-in annotations are used

## Narrowest fix point

**Lines 878-888 in `pkg/controller/certificate-shim/sync.go`**

When built-in annotations are detected, add `group = ""` to clear the default:

```go
issuerName, issuerNameOK := annotations[cmapi.IngressIssuerNameAnnotationKey]
if issuerNameOK {
    name = issuerName
    kind = cmapi.IssuerKind
    group = "" // ADDED: Clear group for built-in issuer
}

clusterIssuerName, clusterIssuerNameOK := annotations[cmapi.IngressClusterIssuerNameAnnotationKey]
if clusterIssuerNameOK {
    name = clusterIssuerName
    kind = cmapi.ClusterIssuerKind
    group = "" // ADDED: Clear group for built-in cluster issuer
}
```

This ensures explicit `cert-manager.io/issuer-group` annotations (lines 895-898) still override the cleared value for external issuers.

## Blast radius assessment

### Affected
- Both Gateway and Ingress resources using built-in issuer annotations
- Any deployment with non-empty `--default-issuer-group` flag

### Not affected
- Resources using explicit `cert-manager.io/issuer-group` annotation (external issuers)
- Resources without cert-manager annotations
- Ingress resources where tests already expect omitted group

### Risk mitigation
- Existing tests expect omitted group (line 2301-2304), confirming this is correct behavior
- Fix is scoped to built-in annotation handling only
- External issuer annotations still override via explicit group annotation
