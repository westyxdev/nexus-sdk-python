# westyx-nexus-openfeature

OpenFeature provider for the [Westyx Nexus](https://westyx.dev) Python SDK.

## Installation

```bash
pip install westyx-nexus-openfeature
```

## Usage

```python
from westyx_nexus import NexusClient, NexusConfig
from nexus_openfeature import NexusProvider
from openfeature import api as openfeature_api

client = NexusClient.create(NexusConfig(base_url="https://<slug>.westyx.dev", api_key="wxs_..."))
openfeature_api.set_provider_and_wait(NexusProvider(client))

of_client = openfeature_api.get_client()
enabled = of_client.get_boolean_value("dark-mode", False)
```

## Behaviour

- `get_boolean_value` resolves per user when the `EvaluationContext` carries a `targeting_key`: AB tests, cohort rules and percentage rollouts apply, and the reason is `TARGETING_MATCH`. Without a targeting key it reads the synced snapshot and reports `STATIC`.
- `get_string_value`, `get_integer_value`, `get_float_value`, `get_object_value` delegate to `NexusClient.get_config(key)` and are never targeted - targeted evaluation is a flag concept.
- Only string context fields are sent as attributes; the service's cohort matcher compares strings, so a non-string field is dropped and reported through the logger rather than coerced.
- A missing flag or config key returns `Reason.DEFAULT` + `ErrorCode.FLAG_NOT_FOUND`.
- A type mismatch returns `Reason.ERROR` + `ErrorCode.TYPE_MISMATCH`.
- A targeted request that fails resolves from the snapshot with `Reason.STALE` and no error, so one failed request never hands back the caller's default. While the client holds (`client.halt_reason` is set), targeted evaluations serve the snapshot as `STALE` without a request.
- The memo is keyed by the targeting key and the attributes together; a snapshot change drops it and emits `PROVIDER_CONFIGURATION_CHANGED`.
- `get_float_value` returns `TYPE_MISMATCH` for an integer beyond +-2^53, which a float cannot hold exactly.
- `resolve_boolean_details_async` runs a targeted evaluation that needs a request in a worker thread, so it never blocks the event loop.

## Requirements

- Python >= 3.11
- `westyx-nexus-sdk` of the same release (`>= 0.20.0`: the provider follows `client.on_change` and `client.halt_reason`)
- `openfeature-sdk >= 0.8.2, < 0.11`
