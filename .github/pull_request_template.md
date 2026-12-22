<!--
The title becomes the squashed commit's message: imperative, saying what
changes, such as "Expire trusted issuers' keys and renew them on a schedule".
-->

## What and why

<!-- What this changes, and why. For anything larger than a small fix, link the issue where the design was agreed. Name the issue this implements on the Fixes line, or write Fixes N/A. -->

Fixes #

## Checklist

- [ ] New behaviour has tests, and a bug fix has a test that fails without the fix.
- [ ] Docs, samples and notes say what the code now does.
- [ ] Every commit is signed off (`git commit -s`, or the repository's hooks).
- [ ] Nothing here lets an input control more than the [threat model](docs/notes/threat-model.md) allows, or the threat model and [assurance case](docs/notes/assurance-case.md) are updated.
