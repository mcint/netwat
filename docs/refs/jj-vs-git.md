---
title: jj vs git norms (as met in this repo)
date: 2026-12-10
kind: ref
tldr: In a colocated jj repo, git HEAD is normally detached at @- and no branch is "checked out"; bookmarks (jj's branches) never move on their own. "Git root on main" is a git habit. The jj way is to keep working at @ and move `main` when a change is ready (`jj bookmark set main -r @-`). Belongs eventually in ClaudeCollab's git-* learnings dirs.
---

# jj vs git norms

The repo uses jj 0.41, colocated (`.jj/` beside `.git/`).

| you want | git habit | jj norm |
|---|---|---|
| "what am I on" | `HEAD` → `refs/heads/main` | `@` is the working-copy *commit*; there is no current branch. Git sees a detached `HEAD` at `@-`. |
| save work | `git add` + `git commit` | Nothing to stage: `@` is snapshotted on every jj command. `jj commit -m …` describes `@` and starts a new empty one. `jj commit <paths>` splits off just those paths. |
| put `main` at my work | the branch advances when you commit | Bookmarks never move on their own: `jj bookmark set main -r @-` (or `jj bookmark move main --to @-`). |
| start a new line | `git switch -c x` | `jj new main` (anonymous), then `jj bookmark create x -r @` only if it needs a name. |
| land a branch made by git (e.g. an agent worktree) | `git merge` | `jj git import` (automatic on the next jj command), then `jj new <bookmark>` or `jj rebase -r @ -d <bookmark>`. |
| tidy branches | `git branch -d` | Every git branch arrives as a bookmark. Stale ones: `jj bookmark delete 'glob:"slice/*"' 'glob:"worktree-agent-*"'`. This drops the refs, but the commits stay reachable in the op log. |
| parallel checkouts | `git worktree add` | `jj workspace add ../x`. Git worktrees still work in a colocated repo, but jj doesn't track their working copies, so their commits arrive by import. |
| guard a branch from push | a pre-push hook | Git hooks don't run on jj commands. Use `git.private-commits = '::bookmarks(glob:"draft/*")'`, which is set here for `draft/intent`. |
| per-tree identity | `includeIf "gitdir:…"` | jj ignores `includeIf`. Use `[[--scope]]` with `--when.repositories = ["~/dev-llm/"]` in jj's user config. |
| undo | reflog + reset | `jj undo`, or `jj op log` then `jj op restore`. |

## What happened in this repo

- **Where `main` is:** after landing, `main` still pointed at the first import commit (`db3b358`). jj had imported `worktree-docs-claude-spec` and moved `@` on top of it, but nothing moves `main`. Fix: `jj bookmark set main -r worktree-docs-claude-spec`.
- **Detached `HEAD`:** git showed a detached `HEAD` at `@-`. That is expected in a colocated repo, not an error.
- **Stale bookmarks:** the agent worktrees left about eight bookmarks behind (`slice/*`, `worktree-agent-*`). Delete them as above, or keep them as history markers (they cost nothing).

## Suggested loop here

```sh
jj new main                       # start on main
# … edit; jj snapshots …
jj commit -m "feat(x): …"         # or: jj commit file.go -m …  (well-scoped)
jj bookmark set main -r @-        # advance main when the change is ready
```

When agents work in git worktrees, land their branches with `jj new <branch>` (or a rebase), then set `main`.
