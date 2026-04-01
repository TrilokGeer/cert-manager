# cert-manager issue #8618 — GitHub Spec-Driven Development Pack

This repository pack is a ready-to-run, file-based workflow for using an AI coding agent to:

1. understand issue #8618
2. refine a feature/bug-fix spec
3. generate a technical plan
4. break the work into executable tasks
5. implement the code change
6. prepare a pull request

It follows the file layout and workflow used by GitHub Spec Kit:

- `spec.md` — what and why
- `plan.md` — technical implementation plan
- `tasks.md` — ordered task breakdown
- `research.md` — assumptions and repo reconnaissance
- `quickstart.md` — how to validate the change manually
- `AGENTS.md` and `.github/copilot-instructions.md` — repository-level agent instructions

## Suggested workflow

### Option A — GitHub Copilot / VS Code / Agent Mode

1. Open this folder in your editor.
2. Copy the files into a working branch in a clone of `cert-manager/cert-manager`.
3. Start with `prompts/01-specify.md`.
4. Then run `prompts/02-plan.md`.
5. Then run `prompts/03-tasks.md`.
6. Then run `prompts/04-implement.md`.
7. Finally run `prompts/05-pr.md`.

### Option B — GitHub Spec Kit flow

If you already use Spec Kit slash commands, map the files like this:

- `/speckit.specify`  -> refine `spec.md`
- `/speckit.plan`     -> refine `plan.md`
- `/speckit.tasks`    -> refine `tasks.md`
- `/speckit.implement`-> execute `tasks.md`

## Feature folder

All issue-specific artifacts are under:

`specs/8618-gateway-issuer-group/`

## Expected outcome

The AI agent should produce a bug fix that ensures Gateway-annotation generated `Certificate.spec.issuerRef.group` is:

- omitted when the logical default applies, or
- explicitly set to `cert-manager.io`

and never set to `cert-manager`.
