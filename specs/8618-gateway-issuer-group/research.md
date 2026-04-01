# Research and reconnaissance

## Known facts from the issue
- The bug is specific to Certificates generated from Gateway API annotations.
- The generated `Certificate.spec.issuerRef.group` is reported as `cert-manager`.
- The expected value is omitted or `cert-manager.io`.
- A related helm setting for ingress shim default issuer group does not fix the reported Gateway behavior.

## Likely repo areas to inspect
The exact file paths must be verified in the current checkout, but likely candidates include:

- `pkg/controller/certificate-shim/`
- `pkg/controller/certificate-shim/gateways/`
- any annotation parsing helper shared by ingress and gateway shims
- tests under a matching `certificate-shim` package

## Hypotheses

### H1
Gateway code path maps a built-in issuer alias to `cert-manager` instead of `cert-manager.io`.

### H2
A shared parser returns a short logical name that is acceptable internally in some flows but is copied directly into `Certificate.spec.issuerRef.group` in the Gateway flow.

### H3
The bug only affects built-in cert-manager issuer annotations, not explicit external issuer groups.

## Repo discovery checklist for the agent
1. Search for `cert-manager.io/cluster-issuer`.
2. Search for logic that constructs `cmapi.ObjectReference` or `cmmeta.ObjectReference` for a Certificate issuerRef.
3. Search for string literals:
   - `cert-manager`
   - `cert-manager.io`
4. Search test files for Gateway annotation coverage.
5. Identify the narrowest place where built-in annotation defaulting can be normalized.

## Commands to run in a local clone
```bash
git checkout -b fix-8618-gateway-issuer-group
rg -n "cert-manager.io/cluster-issuer|cert-manager.io/issuer" pkg test internal
rg -n "issuerRef" pkg test internal
rg -n 'cert-manager\.io|cert-manager' pkg test internal
rg -n "Gateway" pkg/controller test
```

## Implementation preference
Prefer one of these in order:
1. fix Gateway-specific translation if the bug is local to that path
2. fix shared normalization logic if tests show the shared logic is wrong and the blast radius is understood
3. avoid broad refactors
