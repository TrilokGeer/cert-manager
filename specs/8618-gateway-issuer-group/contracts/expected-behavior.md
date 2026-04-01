# Expected behavior contract

## Built-in issuer annotations
For Gateway-annotation generated Certificates:

### Case A
Input annotations:
```yaml
cert-manager.io/cluster-issuer: my-cluster-issuer
```

Valid output contract:
```yaml
spec:
  issuerRef:
    name: my-cluster-issuer
    kind: ClusterIssuer
```

or

```yaml
spec:
  issuerRef:
    name: my-cluster-issuer
    kind: ClusterIssuer
    group: cert-manager.io
```

Invalid output:
```yaml
spec:
  issuerRef:
    group: cert-manager
```

### Case B
Input annotations:
```yaml
cert-manager.io/issuer: my-issuer
```

Valid output contract:
```yaml
spec:
  issuerRef:
    name: my-issuer
    kind: Issuer
```

or

```yaml
spec:
  issuerRef:
    name: my-issuer
    kind: Issuer
    group: cert-manager.io
```

## External issuer annotations
If a user explicitly selects an external issuer group, preserve it exactly.
