#!/usr/bin/env bash
set -euo pipefail

base="specs/8618-gateway-issuer-group"
required=(spec.md plan.md tasks.md research.md quickstart.md acceptance-checklist.md issue.md)

for f in "${required[@]}"; do
  if [[ ! -f "$base/$f" ]]; then
    echo "Missing required file: $base/$f" >&2
    exit 1
  fi
done

echo "Spec pack looks complete."
