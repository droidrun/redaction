# Releasing

One version number for all three packages: `ts/package.json` (npm), `python/pyproject.toml` (with its
entry in `python/uv.lock`) and the `Version` constant of `go/version.go`. CI checks on every pull request
that they are equal (`tools/release-version --check`).

1. **Bump PR.** On a branch from `main`: `tools/release-version X.Y.Z`, move the `reason` of every entry of
   `spec/changes/unreleased.json` into the CHANGELOG entry of X.Y.Z (compat-mode changes under "Breaking",
   `leak` entries under "Now visible"), leave the entries and the file's `baseline` as they are, commit (`chore(redaction): release X.Y.Z`), open a
   PR, get it reviewed and merged into `main`. Nothing else changes in that PR. Until the tag exists the release
   gate still compares with the previous release, and the entries still approve against it.
2. **Tag.** Push the tag `vX.Y.Z` on the merge commit (`git tag vX.Y.Z <sha> && git push origin vX.Y.Z`). Only
   the owner pushes release tags.
3. **The workflow** (`publish.yml`, trigger: tag `v*`) has three jobs, each with only the permission it needs.
   `check` (read only) verifies that the tag equals the version of all three packages and that the commit is on
   `main`, then runs `sync-spec --check`, typecheck, tests, build, `lint-spec`, `gen-letters --check` (Unicode
   table) and `check-pack`. `tag` (the only job with `contents: write`, no checkout and no install) pushes the
   tag `go/vX.Y.Z` on the same commit through the API (the Go module lives in `go/`, so its tag carries the `go/`
   prefix); a re-run finds an existing tag on the same commit, lightweight or annotated, and goes on; on another
   commit it fails. `publish` (`packages: write`) builds and publishes the npm package. The Go tag comes first
   because a tag step can be re-run and an npm publish cannot.
   **If `publish` reports a failure, check the registry before re-running**: an upload that succeeded before the
   failure was reported makes a re-run fail on the existing version (`npm view @droidrun/redaction@X.Y.Z
   --registry https://npm.pkg.github.com`); then the release is done and nothing is published twice.
4. **Python** is not published to an index. Consumers pin the full commit SHA of the release commit
   (`git = "https://github.com/droidrun/redaction.git"`, `rev = "<40-character SHA>"`, `subdirectory = "python"`, see
   [`python/README.md`](python/README.md)).
5. **Go** consumers use `github.com/droidrun/redaction/go@vX.Y.Z`, resolved by the public Go proxy.
6. **Release gate.** The first pull request after the tag empties `entries` in `spec/changes/unreleased.json` and
   sets its `baseline` to `vX.Y.Z`. Until then the gate prints "approvals are for vA, baseline is vB: empty
   spec/changes/unreleased.json" and applies no approval; it does not fail.
