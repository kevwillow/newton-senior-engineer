# Contributing to Newton

Newton changes routers and Active Directory domains, so a bug can lock someone out. Contributions are welcome;
they follow the same rules the existing code does.

## Report a bug or ask for a feature

Open an issue: <https://github.com/kevwillow/newton-senior-engineer/issues>. For a bug, give the Newton version
or commit, the device and its firmware version, what you did, what happened and what you expected. Remove
addresses, passwords and keys first.

A security hole is not an issue: follow [`SECURITY.md`](SECURITY.md) and report it privately.

## Propose a change

1. Open an issue first for anything bigger than a typo, so we can agree on the approach before you write it.
2. Fork the repository, make the change on a branch, and open a pull request against `main`.
3. The maintainer reviews every pull request. CI must pass (tests, ruff, shellcheck, CodeQL, gitleaks).

## What a change needs

- **A test first.** Every change in behaviour comes with a test that fails without it. The rules are in
  [`docs/design/AGENTS.md`](docs/design/AGENTS.md).
- **No weaker safety.** Never loosen an approval, rollback, policy or leash check to make a test pass. A change
  that writes to a device arms the device-side undo first.
- **Commands as argument lists**, never shell strings built from input.
- **The suites pass.** How to run them, no hardware needed:
  [`docs/TESTING-FOR-REVIEWERS.md`](docs/TESTING-FOR-REVIEWERS.md).
- **A changelog line** in [`CHANGELOG.md`](CHANGELOG.md) for anything a user would notice.

By contributing you agree that your work is released under the [MIT License](LICENSE).
