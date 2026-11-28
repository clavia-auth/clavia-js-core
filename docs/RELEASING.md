# Releasing

`@clavia-auth/core` is published on npm from a tag, by `.github/workflows/release.yml`. The
**ticket-release** skill prepares a release; this page says what the workflow does and what it needs.

## Once, before the first release

- The npm organisation `clavia-auth` exists, and the maintainer is an owner.
- An npm **granular access token** (npmjs.com → Access Tokens → Generate New Token → Granular Access
  Token): **Read and write** on the scope `@clavia-auth`, **Bypass two-factor authentication** ticked (CI
  cannot answer a one-time password), the shortest expiry that covers the first release. It is the
  `NPM_TOKEN` secret of the `npm` environment of this repository (Settings → Environments). The environment
  can require a reviewer, so nothing is published without a second click, and can be limited to `v*` tags.

## Once, after the first release

- Make this workflow the package's **trusted publisher** on npmjs.com (`@clavia-auth/core` → Settings →
  Trusted publishing → GitHub Actions: organisation `clavia-auth`, repository `clavia-js-core`, workflow
  `release.yml`, environment `npm`). On the same page, publishing access can then disallow tokens.
- Delete the `NPM_TOKEN` secret, and revoke the token on npmjs.com. With no secret, the workflow sets no
  token and npm takes the workflow's OpenID Connect identity instead; provenance is unchanged.

## A release

1. A pull request `Release X.Y.Z`: `version` in `package.json` (`npm version X.Y.Z --no-git-tag-version`),
   and a `## [X.Y.Z] - <date>` section in `CHANGELOG.md` that states the Clavia release the client is
   generated from (`clavia.release`).
2. Once it is merged, and on the maintainer's go, tag `main`:

   ```bash
   git fetch origin main && git tag -a vX.Y.Z -m "X.Y.Z" origin/main && git push origin vX.Y.Z
   ```

3. The workflow then:
   - **verifies** that the tag is on `main`, that the CI checks passed on that commit (the check, and the
     client matching its document), and that `package.json` and `CHANGELOG.md` carry the version;
   - **publishes** the package on npm with a provenance statement (`npm publish --provenance`), under
     `latest`, or `next` for a version with a pre-release part (`0.2.0-rc.1`);
   - **creates the GitHub release**, with the changelog section as its notes.

A version once published on npm cannot be published again: a mistake is a new patch version.

## A newer Clavia release

The client follows the release `package.json` states (`clavia.release`). To move it, set the new release,
run `npm run contract -- --fetch`, and read the difference in `src/management/generated/operations.ts`: a
method removed or renamed is a breaking change (a major version, or a minor one before 1.0), and the
changelog says so. The end-to-end workflow then runs against that release and `edge`.
