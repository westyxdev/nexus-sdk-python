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
tested on 3.11 through 3.15. Latest release: **v0.22.1** - see the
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

## Closed-network proxy and custom Root CA

For Self-Hosted Nexus reached through `wxnet-sidecar` (or a corporate internal Root CA), configure
`NexusConfig` or the matching environment variables:

| Field | Env Var | Default | Behavior |
|---|---|---|---|
| `closed_network` | `WESTYX_CLOSED_NETWORK` | unset (`False`) | When `True` and no `proxy_url` resolves, routes Nexus HTTP/SSE/token-exchange calls via `http://127.0.0.1:<proxy_port>`. Explicit `False` disables proxy even if env vars are set. |
| `proxy_port` | `WESTYX_PROXY_PORT` | `24790` | Loopback proxy port (`1..65535`), validated even when proxy mode is disabled. |
| `proxy_url` | `WESTYX_PROXY_URL` | unset | Origin-only `http://` proxy URL override (no userinfo, path, query, or fragment). Setting it implicitly enables proxy mode. |
| `ca_cert_file` | `WESTYX_CA_CERT` | unset | PEM Root CA bundle augmenting OS/default roots (usable standalone with ambient `HTTPS_PROXY`). |

Proxy mode requires an `https://` Nexus `base_url` and disables `trust_env` on Nexus clients only so
`NO_PROXY=*` cannot bypass the sidecar (`SSL_CERT_FILE` / `SSL_CERT_DIR` are still preserved). Cloud
WIF metadata and Entra ID clients remain isolated. Django and Flask integrations also map
`NEXUS_CLOSED_NETWORK`, `NEXUS_PROXY_PORT`, `NEXUS_PROXY_URL`, and `NEXUS_CA_CERT_FILE`.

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
