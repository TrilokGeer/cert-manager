# Feature Specification: Fix incorrect issuerRef.group for Gateway-annotation generated Certificates

**Feature Branch**: `8618-gateway-issuer-group`
**Type**: Bug fix
**Area**: certificate-shim / Gateway API annotations

## Summary
When cert-manager generates a `Certificate` from a `Gateway` resource annotated with built-in issuer annotations (`cert-manager.io/issuer` or `cert-manager.io/cluster-issuer`), the resulting `Certificate.spec.issuerRef.group` must be omitted (empty string), allowing it to default to `cert-manager.io` per the IssuerReference type definition. The current implementation incorrectly sets `issuerRef.group: cert-manager`, which causes admission webhook rejection.

## Problem statement
The Gateway annotation processing path in `pkg/controller/certificate-shim/sync.go` (specifically `issuerForIngressLike()`) emits an invalid issuer group string `cert-manager` for built-in cert-manager issuers. Per the IssuerReference type definition at `pkg/apis/meta/v1/types.go:52-63`, the `Group` field defaults to `cert-manager.io` when omitted and should be left empty for built-in issuers.

## Goals
1. Fix the generated `Certificate` so built-in Gateway issuer annotations produce an omitted `issuerRef.group` field (consistent with existing Ingress behavior and test expectations).
2. Preserve valid behavior for external issuer groups when users explicitly specify `cert-manager.io/issuer-group` annotation.
3. Cover the regression with automated tests in `pkg/controller/certificate-shim/gateways/controller_test.go` or `sync_test.go`.
4. Keep the fix minimal and low risk, scoped to the `issuerForIngressLike()` function.

## Non-goals
- Redesign annotation semantics.
- Add new user-facing annotations.
- Change Ingress-shim logic (the bug is specific to how Gateway annotations interact with defaults).
- Broaden the patch into a general refactor of certificate-shim.

## User stories

### User story 1
As a cluster operator using Gateway API annotations with `cert-manager.io/cluster-issuer: my-issuer`, I want cert-manager to generate a valid `Certificate` with an omitted `issuerRef.group` field, so certificate issuance succeeds without manual edits.

### User story 2
As a maintainer, I want regression tests for built-in Gateway issuer annotations, so future changes do not reintroduce the invalid `cert-manager` group value.

### User story 3
As a user of external issuers with `cert-manager.io/issuer-group: custom.example.com`, I want the explicit group annotation to be preserved exactly, so the bug fix does not break extension issuers.

## Functional requirements

### FR-1 Built-in cluster issuer annotation
Given a Gateway annotated with `cert-manager.io/cluster-issuer: <name>` (and no explicit `cert-manager.io/issuer-group` annotation), the generated Certificate MUST use:
- `issuerRef.name = <name>`
- `issuerRef.kind = ClusterIssuer`
- `issuerRef.group = ""` (omitted, allowing default to `cert-manager.io`)

**Test oracle**: The generated Certificate matches existing test expectations at `sync_test.go:2301-2304` where IssuerRef omits the Group field.

### FR-2 Built-in namespaced issuer annotation
Given a Gateway annotated with `cert-manager.io/issuer: <name>` (and no explicit `cert-manager.io/issuer-group` or `cert-manager.io/issuer-kind` annotations), the generated Certificate MUST use:
- `issuerRef.name = <name>`
- `issuerRef.kind = Issuer`
- `issuerRef.group = ""` (omitted, allowing default to `cert-manager.io`)

**Test oracle**: Consistent with FR-1 test expectations and IssuerReference type defaults.

### FR-3 Explicit external group preservation
Given a Gateway annotated with:
- `cert-manager.io/issuer-name: <name>` (or `cluster-issuer`)
- `cert-manager.io/issuer-kind: <kind>`
- `cert-manager.io/issuer-group: custom.example.com`

The generated Certificate MUST use:
- `issuerRef.name = <name>`
- `issuerRef.kind = <kind>`
- `issuerRef.group = custom.example.com` (exactly as specified)

**Test oracle**: A new test case demonstrating that explicit `issuer-group` annotations override defaults and preserve custom values.

### FR-4 No invalid shorthand group
The Gateway annotation path MUST NOT produce `issuerRef.group: cert-manager` for any annotation combination.

**Test oracle**: The failing scenario from issue #8618 (Gateway with `cert-manager.io/cluster-issuer` producing `group: cert-manager`) must produce `group: ""` after the fix.

### FR-5 Regression tests
The repository MUST include test coverage in `pkg/controller/certificate-shim/gateways/controller_test.go` or extend `sync_test.go` with:
1. A test case for Gateway with `cert-manager.io/cluster-issuer` expecting omitted group
2. A test case for Gateway with explicit `cert-manager.io/issuer-group: custom.example.com` expecting preserved group

## Acceptance criteria
1. The issue reproduction (Gateway with `cert-manager.io/cluster-issuer`) creates a Certificate with `issuerRef.group` omitted (empty string).
2. The generated Certificate passes cert-manager validation and is accepted by the admission webhook.
3. At least one automated test verifies Gateway + `cluster-issuer` annotation produces omitted group.
4. At least one automated test verifies Gateway + explicit `issuer-group` annotation preserves custom group.
5. Existing Ingress tests continue to pass (no regression in shared code path).
6. The patch modifies only `issuerForIngressLike()` in `pkg/controller/certificate-shim/sync.go` and related tests.

## Root cause analysis
The bug is in `pkg/controller/certificate-shim/sync.go:865-898` (`issuerForIngressLike()` function):
- Lines 868-870 initialize `name`, `kind`, and `group` from `defaults.DefaultIssuerGroup`
- Lines 878-888 correctly set `kind` to `ClusterIssuer` when `cert-manager.io/cluster-issuer` is present
- However, the function does NOT clear the `group` field when built-in annotations are used
- The `defaults.DefaultIssuerGroup` is likely set to `cert-manager` (invalid shorthand) rather than `""` (omitted for default) or `cert-manager.io`
- Lines 895-898 only override group if `cert-manager.io/issuer-group` annotation is explicitly present

**Expected fix location**: Lines 878-888 should clear `group = ""` when built-in annotations are detected, OR the defaults should be corrected at initialization.

## Implementation guidance

### Safest fix approach
When `cert-manager.io/issuer` or `cert-manager.io/cluster-issuer` annotation is present (and `cert-manager.io/issuer-group` is NOT present), set `group = ""` to rely on IssuerReference's default behavior.

### Alternative approach
Change the default initialization at line 870 to use `group = ""` instead of `defaults.DefaultIssuerGroup`, then only set group when explicitly annotated.

### Blast radius validation
- Verify existing Ingress tests continue to pass
- Check if `defaults.DefaultIssuerGroup` is used elsewhere and whether changing it would affect other code paths
- Confirm that omitting group in Certificate YAML is the correct behavior per `pkg/apis/meta/v1/types.go:60-62` (Group defaults to `cert-manager.io`, field is `omitempty`)

## Test plan

### Regression test (new)
Add to `sync_test.go` or `gateways/controller_test.go`:
```go
{
    Name: "Gateway with cluster-issuer annotation produces omitted issuerRef.group",
    IngressLike: buildGateway("gw", "default", map[string]string{
        cmapi.IngressClusterIssuerNameAnnotationKey: "my-cluster-issuer",
    }),
    ExpectedCreate: []*cmapi.Certificate{
        {
            Spec: cmapi.CertificateSpec{
                IssuerRef: cmmeta.IssuerReference{
                    Name: "my-cluster-issuer",
                    Kind: "ClusterIssuer",
                    // Group omitted (empty string, defaults to cert-manager.io)
                },
            },
        },
    },
}
```

### External issuer test (new)
Add to `sync_test.go`:
```go
{
    Name: "Gateway with explicit issuer-group preserves custom group",
    IngressLike: buildGateway("gw", "default", map[string]string{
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
