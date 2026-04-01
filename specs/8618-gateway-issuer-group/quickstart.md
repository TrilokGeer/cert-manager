# Quickstart validation

## 1. Clone and branch
```bash
git clone https://github.com/cert-manager/cert-manager.git
cd cert-manager
git checkout -b fix-8618-gateway-issuer-group
```

## 2. Copy this spec pack into the repo root
Copy:
- `AGENTS.md`
- `.github/copilot-instructions.md`
- `specs/8618-gateway-issuer-group/`

## 3. Repo discovery
```bash
rg -n "cert-manager.io/cluster-issuer|cert-manager.io/issuer" pkg test internal
rg -n "issuerRef" pkg test internal
rg -n "Gateway" pkg/controller test internal
```

## 4. Implement and test
Example placeholders; replace with the exact package paths discovered:
```bash
go test ./pkg/controller/certificate-shim/...
go test ./... | tee /tmp/cm-test.log
```

## 5. Review generated diff
```bash
git diff --stat
git diff
```

## 6. Create commit
```bash
git add .
git commit -m "Fix Gateway-generated Certificate issuerRef group"
```

## 7. Prepare PR body
Use `prompts/05-pr.md` with your AI agent after tests pass.
