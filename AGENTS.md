# authkit-rs

A Rust authentication library for axum services. Read `README.md` before changing its public API or integration rules.

## Rules

- **Never read `.env` files.** Use fake values or values from `compose.yaml`.
- **Configuration.** The library does not read the environment. The host passes `Config`, PostgreSQL, Redis, and mailer dependencies.
- **Security.** `Config`, `SmtpOptions`, tokens, and password hashes must not implement `Debug`. Logs and errors must not quote passwords, tokens, OTPs, hashes, reset links, or connection URLs.
- **Failure handling.** Redis failures must not bypass authentication or limits. Never weaken guards, validation, lints, or tests to pass.
- **Versions.** Use the newest stable release of Rust, crates, images and CI tools. When one must stay behind, say why.
- **Dependencies.** Keep SQLx, Redis, and axum major versions aligned with consumers. New licenses outside `deny.toml` need owner approval.
- **Comments.** Explain only what code cannot show, in at most two lines.
- **Git.** Use Conventional Commits without attribution lines. Stage paths explicitly. Never use `git add -A`, `git add .`, or `git stash`. Do not push, tag, create a remote repository, or open a PR without the owner's instruction.

## Process

- Write a failing test before changing behavior and confirm the expected failure.
- Find the root cause before fixing a bug.
- Get independent and security reviews before merging authentication, permission, input, secret, or infrastructure changes.

## Definition of done

`make lint`, `make test`, `make sqlx-check`, `make consumer-check`, and `cargo deny check` pass.
