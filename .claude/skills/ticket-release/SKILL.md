---
name: ticket-release
description: Prepare a Clavia JS core release — when a slice another repository needs is merged, or when the core's issues of a milestone are all closed — choose the version, write the changelog, bump it, open the release pull request, and after the maintainer's go, tag and publish on npm. Use when asked to release, publish, cut a version or close a milestone.
---

# Release the package

**`@clavia-auth/core` has versions of its own** (clavia's `docs/design/sdks.md` §2, _Versions_):
semantic versions unrelated to Clavia's and to the other SDKs'. Each release states the Clavia
release its Management client is generated from (`clavia.release` in `package.json`) and the
releases it is tested against (that one and `edge`). A milestone (`0.7 SDK`) is a Clavia release:
it groups the work that ships with it, and its name is not this package's version.

## 1. Is it time?

Release when either holds, and not for every merged pull request:

- **A slice another repository needs is merged.** `@clavia-auth/next` and `@clavia-auth/effect`
  depend on a published core (a peer dependency range), so what the core adds reaches them only
  once it is released. An open issue elsewhere that `Depends on clavia-auth/clavia-js-core#<n>`,
  with `#<n>` closed, is waiting for it:

  ```bash
  gh api -X GET search/issues -f q='org:clavia-auth is:issue is:open "Depends on clavia-auth/clavia-js-core"' \
    --jq '.items[] | "\(.repository_url | split("/") | last)#\(.number) \(.title)"'
  ```

- **The core's issues of a milestone are all closed** (or moved to the next one, with the
  maintainer's agreement), so the Clavia release ships with a core tested against it. Unfinished
  work is moved, never released half-done.

  ```bash
  gh api "repos/clavia-auth/clavia-js-core/milestones?state=open" --jq '.[] | "\(.number) \(.title) open=\(.open_issues)"'
  ```

Main must be green, the end-to-end workflow included (the stated release and `edge`).

## 2. Which version

Semantic Versioning; before 1.0, as its spec allows, a minor carries breaking changes:

- **Minor** (`0.2.0`): anything new, and any breaking change: a method gone or renamed after a
  contract update, an option changed or removed, an error that changes shape. Moving
  `clavia.release` to a newer Clavia release is at least a minor.
- **Patch** (`0.1.1`): fixes only, nothing a caller must change.
- **1.0.0** is the maintainer's call. From then on a breaking change is a major version.

A dependent's peer range follows: `@clavia-auth/next` states `^0.2.0` for the core it needs, and a
core minor before 1.0 means a release of each dependent that moves its range.

## 3. Prepare

- `CHANGELOG.md` in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) form: the
  `[Unreleased]` content becomes `## [X.Y.Z] - <date>`, opening with the Clavia release it is
  generated from and tested against, then Added, Changed, Fixed, Security, built from the merged
  pull requests since the last tag, written for the developers who install it, not as a commit
  list. A breaking change says what to do, under Changed. Update the compare links at the end.
- `npm version X.Y.Z --no-git-tag-version` (`package.json` and `package-lock.json`): the Release
  workflow refuses a tag that disagrees with it or with the changelog.
- Branch `chore/release-X.Y.Z`, pull request `Release X.Y.Z` with `Part of` the issue it ships, as
  in **ticket-work**.

## 4. Publish, only after the release pull request is merged and the maintainer says go

Tagging publishes on npm, and a version published there can never be published again: it waits
for an explicit go. What the workflow needs and does is in `docs/RELEASING.md`.

```bash
git fetch origin main && git tag -a vX.Y.Z -m "X.Y.Z" origin/main && git push origin vX.Y.Z
gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
npm view @clavia-auth/core@X.Y.Z version
```

The Release workflow verifies the tag (on `main`, CI green, `package.json` and `CHANGELOG.md`
agree), publishes on npm with provenance and creates the GitHub release with the changelog
section as its notes. Never `npm publish` or create the release by hand: the workflow does both,
and a second one would make it fail.

Then:

- Tell the dependents: the issues found in step 1 can move their peer range.
- Close the milestone in this repository only when its issues are all closed (it has the same
  name in every repository; each closes its own):

  ```bash
  gh api -X PATCH repos/clavia-auth/clavia-js-core/milestones/<number> -f state=closed
  ```

Report the npm and release links.
