---
name: work-independently
description: Work on a change from start to merged pull request without asking David questions along the way. Use when David says "work independently", "implement this independently", "do this on your own" or similar. Never apply it unasked.
---

# Work independently

David asked you to carry the change you are working on to a merged pull request on your own. Everything in `AGENTS.md` still applies (branch, docs, checks, pull request, code review, local run), with the changes below. The mode covers this task only; the next task is back to normal unless David says so again.

## Decide instead of asking

Where `AGENTS.md` tells you to ask David (more than one way to implement, unclear requirements, review recommendations that need a decision), do not ask. For each such question:

1. **Research it.** Read the docs, `CONTEXT.md` and the ADRs in `docs/adr/` once they exist, the code and its history (`git log`, the pull requests that introduced it), and where an outside comparison exists, how others solve it (Auth0, Clerk, Keycloak, Better Auth, Supabase Auth, the WebAuthn and OAuth/OIDC specs).
2. **Question what is there.** Do not take the existing implementation or an earlier decision as given. Ask whether it is still the best design for the architecture as a whole; if it is not and changing it belongs to this change, change it.
3. **Pick the best answer and go on.** Judge from the architecture's point of view: security first, then simplicity, the public API's stability for the apps that use the packages, cost to operate, and how hard the choice is to undo.
4. **Write the decision down** as you make it: the question, the options you weighed, what you chose and why. Keep the list in the pull request description, under "Decisions"; a decision that is hard to reverse and surprising without its context gets an ADR too (`docs/agents/domain.md`).

Overturning an earlier decision of David's or an ADR is allowed, but it must be the first entry in the summary, with what the old decision was and why it no longer holds.

## Merging

After the code review (`/code-review medium --comment` or higher) you may merge the pull request yourself, once all of these hold:

- every review finding is fixed or answered in its thread,
- the pull request's CI is green, and you ran what `AGENTS.md` lists under Testing for what you changed,
- the branch merges cleanly with `main`,
- you exercised the change in the locally running stack.

Squash merge, like the other pull requests. For a sequence of dependent changes, merge each pull request before starting the next on fresh `main`.

## What still needs David

Independence covers the code and the local stack. Stop and ask before any of these, even in this mode:

- a release (`npm run release`, a `v*` tag, publishing to npm) and every deploy (madauth.com, an AWS stack),
- a breaking change to a published package's public API or to the store's schema that an app cannot take with a plain upgrade,
- sign-ins and credentials at a provider (Google, GitHub, Microsoft, Azure, AWS): David enters them himself,
- anything that costs money or creates accounts,
- new issues, and comments outside this pull request,
- deleting data or branches of others, and killing a process that occupies a port.

If such a step blocks the change, finish everything else first and put the step in the summary.

## Summary at the end

Close with one message to David:

1. What was built and the merged pull request(s).
2. **Every decision you took**: question, choice, reason in one line each. Overturned earlier decisions first.
3. What is not done or not verified, and the steps that need David (e.g. the release).
