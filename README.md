# westyx-nexus-sdk

Official Python SDK for the [Westyx Nexus](https://westyx.dev) secrets, configs, and feature flags
platform. Reads are served from an in-memory cache, so `get_config` / `get_flag` / `get_secret`
answer without a network call; a background refresh and a live stream keep the cache current
within milliseconds of a change. Sync and async clients, Django / FastAPI / Flask adapters.

**Documentation: [docs.westyx.dev/sdks/python](https://docs.westyx.dev/sdks/python)** - start with
[Installation](https://docs.westyx.dev/sdks/python/installation).

## Packages

| Package | For |
|---|---|
| `westyx-nexus-sdk` | `NexusClient`, `AsyncNexusClient` and the framework adapters; one runtime dependency (`httpx`) |
| `westyx-nexus-openfeature` | The OpenFeature provider (`nexus_openfeature.NexusProvider`) |

The two release together and share one version number. Python 3.11 or newer; every release is
tested on 3.11 through 3.15. Latest release: **v0.22.0** - see the
[version history](https://docs.westyx.dev/sdks/python/version-history).

## Install

```sh
pip install westyx-nexus-sdk
```

## Quick start

```python
from westyx_nexus import NexusClient, NexusConfig

with NexusClient.create(NexusConfig(
    base_url="https://blue-ocean-a5rx7.westyx.dev",
    api_key="wxs_...",
)) as nexus:
    db_url = nexus.get_config("database.url")
    stripe = nexus.get_secret("stripe.key")
    new_flow = nexus.get_flag("checkout.v2", default=False)
```

`create()` performs the first sync and starts the live stream; leaving the `with` block (or
`close()`) stops it, waits for background work, and removes the file-type secrets on disk.

## Building from source

```sh
pip install -c ci/requirements.txt -e ".[dev,django,fastapi,flask,aws-iam]" openfeature-sdk
pip install --no-deps -e nexus_openfeature/
pytest tests && pytest nexus_openfeature/tests
ruff check . && mypy && pyright && bandit -r src nexus_openfeature/src
python -m build           # dist/*.whl + dist/*.tar.gz
```

`ci/requirements.txt` pins the tools and dependency versions CI uses; `ci/floor.txt` holds the
declared floors of the extras.

## License

MIT
