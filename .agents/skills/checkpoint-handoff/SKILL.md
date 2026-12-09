---
name: checkpoint-handoff
description: Record a verified checkpoint in STATE.md (and SESSION_HANDOFF.md when the handoff changes) after meaningful progress, before a long operation, or before handing off unfinished work in this repository. Use when asked to checkpoint, record progress, save state, or prepare a fresh-chat handoff.
---

# Checkpoint and handoff

The required contents are defined in
[the checkpoint workflow](../../../docs/development.md#checkpoint-and-handoff).
This skill is the order of operations, not a second copy of that list.

1. **Observe, don't recall.** From the repository root, record the facts you
   will write before editing:
   `git rev-parse HEAD`, `git branch --show-current`, `git status --short`.
   For PRs and CI, read their current status (open, merged, run conclusion)
   instead of carrying forward the previous checkpoint's wording.
2. **Run the relevant checks** in [development and validation](../../../docs/development.md#commands).
   Note each command and its actual result. A check that could not run is
   recorded as not run, with the reason.
3. **Rewrite [STATE.md](../../../STATE.md).** Replace obsolete status instead of
   appending to it. Set the date, revision and branch from step 1, list the checks
   from step 2, and end with the exact next command or action. Move durable facts
   to [PROJECT.md](../../../PROJECT.md).
4. **Update [SESSION_HANDOFF.md](../../../SESSION_HANDOFF.md)** only if the goal,
   baseline or paste-in prompt changed.
5. **Check before saving.**
   - Every relative link and `#anchor` you touched resolves.
   - Every revision, PR and run you cite matches step 1. If the work merged,
     the checkpoint says so.
   - No tokens, API keys or other credentials appear.

## Done when

- `git diff --stat` shows only the checkpoint files you meant to change.
- The STATE.md revision equals `git rev-parse HEAD`, or the parent commit
  if the checkpoint goes into the same commit.
- The next action in STATE.md is a single concrete step someone else could run.
