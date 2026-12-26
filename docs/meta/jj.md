---
title: Using jj here, and what other projects do
date: 2026-12-26
kind: experiment
status: running since 2026-12-10
tldr: >
  This repo is jj colocated with git. Public projects that use jj mostly keep
  git as the public interface and describe jj as the maintainer's tool. Five
  were read directly; the common threads are one reviewable change per commit,
  no fixup commits, and checks that don't rely on git hooks, because jj
  doesn't run them. Command reference is in ../refs/jj-vs-git.md.
---

# Using jj here, and what other projects do

## What we're trying

jj (Jujutsu) colocated with git: `.jj/` sits beside `.git/`, and both tools see the same commits. The questions were whether it makes small, well-scoped commits easier, and whether it gets along with coding agents that work in git worktrees.

## What other projects do

Read on 2026-12-26, from each repo's contributor docs:

| project | language | what it tells contributors |
|---|---|---|
| [jj-vcs/jj](https://github.com/jj-vcs/jj/blob/main/docs/contributing.mdx) | Rust | Commits are reviewed one by one and PRs aren't squash-merged. Amend the commit under review rather than adding a fixup; `jj git push` force-pushes the bookmark. Doesn't use Conventional Commits. |
| [hanwen/go-fuse](https://github.com/hanwen/go-fuse/blob/master/AGENTS.md) | Go | "Prefer `jj` over raw git for history edits." Review is on Gerrit, so each commit is one change, and its `Change-Id` survives amending. |
| [ThomasMarcelis/ibkr-go](https://github.com/ThomasMarcelis/ibkr-go/blob/main/CONTRIBUTING.md) | Go | jj is the default workflow and git the GitHub layer. Dry-run pushes first. Run checks by hand before publishing, since jj doesn't run git hooks. |
| [rue-language/rue](https://github.com/rue-language/rue/blob/trunk/AGENTS.md) | Rust | Agents must not change the checkout with git. Start with `jj new 'trunk()'`, push with `-c @`, open the PR with `gh`. |
| [wincent/wincent](https://github.com/wincent/wincent/blob/main/CONTRIBUTING.md) | dotfiles | Commits are made with git in a sandbox, then brought in with `jj git import`. Moved off submodules, which jj doesn't support. |

This is a sample found by code search, not a survey. A similar search for agent instructions turned up many `AGENTS.md` files that mention colocated jj.

**Common threads:**
- Git stays the public interface. Nobody requires jj to send a patch.
- One commit is one reviewable change, amended in place.
- Checks run in CI or by hand, never in git hooks.
- Where agents are involved, the docs say which tool may change history.

## What we do

| norm | why |
|---|---|
| Contributors can use plain git | least surprise |
| `main` moves only by hand: `jj bookmark set main -r @-` | bookmarks don't follow commits, so landing is deliberate |
| CI runs vet and tests | jj doesn't run git hooks |
| Private branches are blocked in jj's own config (`git.private-commits`) | a pre-push hook wouldn't run |
| Agents commit with git in a worktree; jj imports the branch | git worktrees aren't jj workspaces |
| Conventional Commits | this repo's habit, though jj itself avoids them |

## What we've found so far

- **Good:** splitting work by path (`jj commit <paths>`) makes small commits cheap, and `jj undo` makes history edits safe to try.
- **Surprising:** git shows a detached `HEAD` all the time. That's normal here, but it confuses tools that ask "which branch?".
- **Costly:** every agent branch arrives as a bookmark. After two weeks there were 16 stale ones.
- **A real miss:** four finished commits sat on an agent's branch for ten days because nothing moved `main`. A "what isn't on `main`?" check belongs at the end of each session: `jj log -r 'bookmarks() ~ ::main'`.

- **Cleaning up is easy once you check:** all 16 stale branches turned out to be fully merged (`git merge-base --is-ancestor`), so their worktrees could go.
- **Rewriting old history is where jj shines.** Taking a private file out of the first commit was one command, `jj restore --from 'root()' --into <commit> --ignore-immutable <file>`. Every later commit and bookmark followed, and `jj undo` could take it back. With git this needs `git filter-repo`.

## Still open

- Stacked pull requests: worth it with one maintainer?
- `jj workspace` for agents instead of git worktrees.
