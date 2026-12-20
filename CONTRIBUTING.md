# Contributing to zbus_polkit

We welcome contributions from everyone in the form of suggestions, bug reports, pull requests, and
feedback. This document gives some guidance if you are thinking of helping us.

Please reach out here in a Github issue, or in the [#zbus:matrix.org][matrix-room] Matrix room if we
can do anything to help you contribute.

## Submitting bug reports and feature requests

You can create issues [here][new-issue]. When reporting a bug or asking for help, please include
enough details so that the people helping you can reproduce the behavior you are seeing. For some
tips on how to approach this, read about how to produce a [Minimal, Complete, and Verifiable
Example][mcve].

When making a feature request, please make it clear what problem you intend to solve with the
feature, any ideas for how the crate in question could support solving that problem, any possible
alternatives, and any disadvantages.

## Submitting Pull Requests

If you're an external contributor, you must wait for a maintainer to agree to your change in an
issue before you open a pull request for it, bug fixes included. If there's no issue for the change
yet, [create one](#submitting-bug-reports-and-feature-requests); otherwise, comment on the existing
one. This saves you from spending time on a change that we can't accept, for example because it goes
against a deliberate design decision. Trivial fixes, such as for a typo, a broken link or an obvious
one-line bug, are exempt. If in doubt, ask in an issue first. Don't disclose a suspected security
vulnerability in an issue or a pull request, though: report it privately, as
[SECURITY.md](SECURITY.md) describes.

Same rules apply here as for bug reports and feature requests. Plus:

- We prefer atomic commits. Please read [this excellent blog post][atomic-commits] for more
  information, including the rationale. For larger changes, consider splitting your pull request
  into a series of focused commits.
- Please follow the [guidelines for commit messages](#commit-messages) below.
- When addressing review comments, fix the existing commits in the PR (rather than adding additional
  commits) and force push (as in `git push -f`) to your branch. You may find
  [`git-absorb`][git-absorb] and [`git-revise`][git-revise] extremely useful, especially if you're
  not very familiar with interactive rebasing and modifying commits in git.
- An AI agent reviews pull requests on behalf of the maintainers and identifies itself in each
  review and comment. Treat its feedback as you would any other reviewer's. If you disagree with
  a finding, please reply and explain why.

### Commit messages

A commit message gives the reviewers, and whoever reads the history later, the context that the
diff can't. It consists of a summary line, a body and, where the commit fixes an issue, a reference
to it, separated by blank lines. For example:

```text
💣 Check the length of a buffer before reading from it

Return an error when the buffer is empty. Previously, trying to read
its first byte caused a panic.

Fixes #1234
```

The summary line:

- Starts with an emoji, followed by a space. You can either use the [`gimoji`][gimoji] CLI tool
  (which can be installed as a commit hook) or pick one directly from [here][gimoji-list] (please
  remember to copy the emoji itself and not the `:emoji-code:` string, by just clicking on it).
  **NOTE:** This is a curated list of emojis that have specific meanings. Please use one of the
  methods recommended here to select/fetch the most appropriate one. 🙏 Where possible, please
  choose the most specific emoji over a generic one. For example, use 💣 rather than 🐛 for the
  fix of a crash.
- Then summarizes the change, with no prefix naming a package or a part of the code. The summary is
  a single sentence in the imperative ("Add", not "Added" or "Adds"), starts with a capital letter
  and has no period at the end. It describes the change itself, not the issue that it addresses or
  its benefits, which go in the body. It also becomes the entry of the change in the changelog, so
  make it precise.
- Is at most 72 characters long, emoji included. CI rejects a longer one, and counts most emojis as
  two or three characters.

The body:

- Explains what the commit changes and why, in plain prose. There's no need to explain how: the diff
  shows that. Think of it as an email to the other developers, or to yourself months from now. A PR
  description summarizes the PR as a whole, while each commit message describes its own commit.
- Is wrapped at 72 characters. CI rejects lines longer than 74 characters. Lines containing
  HTTP or HTTPS URLs are exempt, as are Git trailers with an email address.
- Says why, when the commit reverts another: the message that `git revert` writes only says which
  commit it reverts.

If the commit fixes an issue, add a line such as `Fixes #1234` in its own paragraph after the body
and before any Git trailers. GitHub closes the issue when the commit reaches the default branch.
The changelog entry includes the issue number.

### Code layout

Within a module, order items top-down, as described in [rustls' contribution guide][rustls-layout]:
items depend on items defined _below_ them, not above. In practice: the public API sits near the top
of the file, private helpers below the code that calls them, simple `const`s below their users, and
`#[cfg(test)] mod tests` at the very bottom.

### Legal Notice

When contributing to this project, you **implicitly** declare that:

- you have authored 100% of the content,
- you have the necessary rights to the content, and
- you agree to providing the content under the [project's license](LICENSE).

## Running the test suite

We encourage you to check that the test suite passes locally before submitting a pull request with
your changes. If anything does not pass, typically it will be easier to iterate and fix it locally
than waiting for the CI servers to run tests for you.

```sh
# Run the full test suite, including doc tests, with each set of features that CI tests: the
# default ones (zbus's default runtime and the `agent` feature), Tokio alone, and all of them.
cargo test
cargo test --no-default-features --features tokio
cargo test --all-features
```

The `Authority` tests in `tests/authority.rs` talk to the polkit daemon when one is answering on
the system bus, and to an in-process mock of the same interface when there is none. Set
`ZBUS_POLKIT_MOCK` to use the mock even where a daemon is running, and `ZBUS_POLKIT_REQUIRE_REAL`
to turn a missing daemon into a failure rather than a fallback. CI runs the tests above against a
daemon, with `ZBUS_POLKIT_REQUIRE_REAL` set, and the `Authority` tests once more against the mock,
for the checks that only the mock can make:

```sh
ZBUS_POLKIT_MOCK=1 cargo test --all-features --test authority
```

With `ZBUS_POLKIT_REQUIRE_REAL` set, the test of the `Changed` signal also fails where it can't
write a rules file to `/etc/polkit-1/rules.d`, which it does to have the daemon reload and emit the
signal. CI hands that directory to the user that runs the tests, on a runner that it throws away
afterwards, so leave the variable unset on your own machine.

Also please ensure that code is formatted correctly by running:

```sh
cargo +nightly fmt --all
```

and clippy doesn't see anything wrong with the code, with the same sets of features:

```sh
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features --features tokio -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
```

Please note that there are times when clippy is wrong and you know what you are doing. In such
cases, it's acceptable to tell clippy to [ignore the specific error or warning in the
code][clippy-allow].

If you intend to contribute often or think that's very likely, we recommend installing the commit
hook provided by [`gimoji`][gimoji], as well as the git hook scripts contained within this
repository, which run `rustfmt` before each commit and `clippy` before each push. You can enable
them with:

```sh
cp .githooks/* .git/hooks/
```

The two do not conflict: `gimoji` installs a `prepare-commit-msg` hook, while the scripts here are
`pre-commit` and `pre-push` hooks.

## Conduct

In all zbus-related forums, we follow the [Rust Code of Conduct][rust-code-of-conduct]. For
escalation or moderation issues please contact Zeeshan (zeeshanak@gnome.org) instead of the Rust
moderation team.

[atomic-commits]: https://www.aleksandrhovhannisyan.com/blog/atomic-git-commits/
[clippy-allow]: https://github.com/rust-lang/rust-clippy#allowingdenying-lints
[gimoji]: https://github.com/zeenix/gimoji
[gimoji-list]: https://zeenix.github.io/gimoji/
[git-absorb]: https://github.com/tummychow/git-absorb
[git-revise]: https://github.com/mystor/git-revise
[matrix-room]: https://matrix.to/#/#zbus:matrix.org
[mcve]: https://stackoverflow.com/help/mcve
[new-issue]: https://github.com/z-galaxy/zbus_polkit/issues/new
[rust-code-of-conduct]: https://www.rust-lang.org/conduct.html
[rustls-layout]: https://github.com/rustls/rustls/blob/main/CONTRIBUTING.md
