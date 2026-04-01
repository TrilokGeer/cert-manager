# Issue context

- Issue: cert-manager/cert-manager#8618
- Title: Incorrect issuer group when using Gateway API annotations
- Type: bug
- Status at time of pack creation: open

## Reported problem
When a `Gateway` resource uses supported cert-manager annotations such as `cert-manager.io/cluster-issuer`, the generated `Certificate` has:

```yaml
spec:
  issuerRef:
    group: cert-manager
    kind: ClusterIssuer
    name: my-cluster-issuer
```

but the group should be omitted or set to `cert-manager.io`.

## User-visible failure
The admission webhook rejects the generated resource because the signer reference resolves to the wrong group.

## Reproduction summary
1. Create a Gateway with cert-manager annotations.
2. Let the gateway shim generate a Certificate.
3. Observe `issuerRef.group: cert-manager`.
4. Certificate creation fails until the field is edited to `cert-manager.io` or removed.

## Environment from the issue
- Kubernetes: 1.34.2
- cert-manager: 1.20.0
- Install method: helm
