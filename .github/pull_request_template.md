## Summary

<!-- What changes and why, in a few sentences. -->

## Changes

<!-- The rule family or area this touches. One rule family per pull request. -->

## Testing

- [ ] One rule family only
- [ ] Must-hit and must-stay vectors added for every rule change (compat, and strict / strict + `pii` twins where the rule runs there)
- [ ] `bun tools/release-diff.ts` is green
- [ ] Every behaviour change the gate reports is approved in `spec/changes/unreleased.json`, with a reason
- [ ] A gap this change closes is deleted from `spec/gaps.json`
- [ ] The release bump is not in this pull request
