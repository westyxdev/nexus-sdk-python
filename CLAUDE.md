# Nexus Python SDK

This is one of the Westyx Nexus SDKs - eight backend SDKs (Go, .NET, Node.js, Python, Spring Boot, Kotlin, PHP, Rust) and three browser SDKs (Angular, React, Vue) sharing one wire contract against the Nexus API. Two invariants apply everywhere: `is_public` was removed from the sync contract (2026-05-25) - a public (`wxp_`) key receives all configs and flags with no per-item visibility filter, and a secret operation is refused by key type/service kind instead; and every release is **tag-driven** - a pushed `vX.Y.Z` git tag on a commit reachable from `origin/main` triggers the publish pipeline, a `main` commit alone releases nothing. This file covers only this repository's own identity, build, test and release commands.

## Identity
- Package: `westyx-nexus-sdk` (PyPI)
- Minimum: Python `>=3.11` (`pyproject.toml` `requires-python`)

## Build / test
- Use a project-local `.venv` for every Python command (never the system pip - see hub).
- Test: `pytest -q`
- Build: `python -m build`

## Release
Tag-driven. Push a semver tag `vX.Y.Z` on a commit reachable from `origin/main`; CI runs `python -m build` then `twine upload` to PyPI. The package version comes from the tag (`CI_COMMIT_TAG`); committing to `main` does not release. No tag = no release.

## Docs to update on release
- This repo's own README
- This SDK's wiki - a separate git repository (`python.wiki`)
- This SDK's page in the `public-documentation` repository's `sdks/python` directory, sibling to this repo
