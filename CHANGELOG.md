# Changelog

## [Unreleased]

### Added

- **Closed-network HTTP/1.1 `CONNECT` proxy and custom Root CA support:** added `closed_network`
  (`WESTYX_CLOSED_NETWORK`), `proxy_port` (`WESTYX_PROXY_PORT`, default `24790`), `proxy_url`
  (`WESTYX_PROXY_URL`), and `ca_cert_file` (`WESTYX_CA_CERT`) to `NexusConfig` for both
  `NexusClient` (including post-fork `_http_factory` rebuilds) and `AsyncNexusClient`.
- Custom CA bundles augment default OS/corporate roots (and `certifi` when installed) via
  `ssl.SSLContext` without replacing standard roots or disabling ambient `HTTPS_PROXY` when only
  `ca_cert_file` is set.
- `trust_env=False` is applied only when a Nexus proxy resolves active, preventing `NO_PROXY=*`
  from bypassing `wxnet-sidecar` while preserving `SSL_CERT_FILE`/`SSL_CERT_DIR` and keeping cloud
  WIF metadata and Entra ID clients untouched.
- Django and Flask integrations map `NEXUS_CLOSED_NETWORK`, `NEXUS_PROXY_PORT`, `NEXUS_PROXY_URL`,
  and `NEXUS_CA_CERT_FILE` in `config_from_settings`.

### Security

- Validates `proxy_url` as origin-only `http://` (rejecting `https://`, userinfo, paths, queries,
  fragments, and invalid ports) with full redaction from errors and `repr()`, validates `proxy_port`
  (`1..65535`) even when disabled, requires `https://` Nexus endpoints in proxy mode, and fails fast
  on missing, unreadable, empty, or malformed PEM files in `ca_cert_file`.

## [0.22.1] - 2026-12-06

### Fixed

- **WIF `auto` detection order:** check `$AWS_WEB_IDENTITY_TOKEN_FILE` and
  `$AZURE_FEDERATED_TOKEN_FILE` before `/var/run/secrets/kubernetes.io/serviceaccount/token`, so
  EKS IRSA and AKS Workload Identity pods using `provider="auto"` select `aws` or `azure`
  (including Entra ID `client_assertion` exchange when `audience` is `api://<client-id>`) instead
  of the mounted Kubernetes ServiceAccount token.
- `westyx-nexus-openfeature` requires `westyx-nexus-sdk>=0.22.1`.

### Changed

- **Upgrade note (`provider="auto"` on EKS IRSA / AKS pods):** pods that mount both the default
  Kubernetes ServiceAccount token and `$AWS_WEB_IDENTITY_TOKEN_FILE` or
  `$AZURE_FEDERATED_TOKEN_FILE` now send the cloud-projected token (or Entra ID access token when
  `audience` is `api://...`) instead of the ServiceAccount token. Deployments relying on a
  `kubernetes` trust policy matched to the ServiceAccount token should either update the trust
  policy or set `provider="kubernetes"` explicitly.

## [0.22.0] - 2026-12-05

### Added

- **AKS Workload Identity Entra ID `client_assertion` exchange:** when `$AZURE_FEDERATED_TOKEN_FILE`,
  `$AZURE_CLIENT_ID`, `$AZURE_TENANT_ID`, and `$AZURE_AUTHORITY_HOST` are set and `WIFConfig.audience`
  is configured to an Entra ID Application ID URI (`api://<client-id>`), the `azure` WIF provider
  (including `provider="auto"`) exchanges the projected federated JWT at
  `${AZURE_AUTHORITY_HOST}/${AZURE_TENANT_ID}/oauth2/v2.0/token` (`grant_type=client_credentials`,
  `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`,
  `scope=<audience>/.default`) to obtain an Entra ID access token for a Nexus `azure` trust policy.
  Without an `api://...` audience, the direct `$AZURE_FEDERATED_TOKEN_FILE` path (for a Nexus
  `kubernetes` trust policy) stays unchanged.

### Changed

- **AKS Workload Identity with `audience="api://<client-id>"`:** deployments that previously set an
  `api://...` `WIFConfig.audience` alongside `$AZURE_FEDERATED_TOKEN_FILE` (including
  `provider="auto"`) now perform the Entra ID token exchange instead of posting the projected AKS
  JWT directly. If your Nexus trust policy is still configured for the AKS OIDC issuer
  (`kubernetes`), either clear `WIFConfig.audience` to keep the direct path or switch the trust
  policy to `azure`.
- Tightened `api://` audience validation (also applied to the Azure IMDS path) to reject empty IDs
  such as `api:///`, query strings (`?`), fragments (`#`), and characters outside printable ASCII.
- `westyx-nexus-openfeature` requires `westyx-nexus-sdk>=0.22.0`.

### Security

- Validates `AZURE_AUTHORITY_HOST` (HTTPS required, rejects userinfo, query strings, fragments, and
  extra paths), `AZURE_TENANT_ID`, and `AZURE_CLIENT_ID`; refuses HTTP redirects, bounds response
  bodies to 64 KiB, enforces a 10 s timeout, and never includes `client_assertion`, `access_token`,
  or Entra error response bodies in SDK errors.

## [0.21.1] - 2026-11-30

### Changed

- Migrated repository to GitHub (`westyxdev/nexus-sdk-python`) and published both `westyx-nexus-sdk` and `westyx-nexus-openfeature` to PyPI.

## [0.21.0] - 2026-11-28

### Fixed

- Supported `AsyncNexusClient` in `NexusProvider` and aborted blocking SSE socket reads on `close()`.

## [0.20.0] - 2026-11-27

Upgrade note: `get_config_as`, the endpoint and option validation, `key_type`, the Django adapter's
startup and the keyless adapter default changed (see Changed); review those call sites when upgrading.

### Added

- `HaltReason` and `client.halt_reason` / `client.degraded`: one hold model for every refusal.
  401, 402, 403 `environment_disabled`, 404, 410 `tenant_deleted` and 423 `service_locked` hold
  background sync and the stream for five minutes and end with one probe; a quarantine holds until
  its deadline (clamped to [5 s, 24 h]); a plain 429 waits for `Retry-After` (seconds or an
  HTTP-date); 5xx and transport failures back off exponentially with jitter up to five minutes.
- `client.on_change(callback)` (returns the unsubscribe) and `client.revision`.
- `NexusTenantDeletedError`, `NexusResponseMalformedError`, `NexusResponseTooLargeError`,
  `NexusClosedError`; `NexusRateLimitedError.retry_after`.
- `X-Nexus-SDK: python/<version>` on every Nexus request and the stream handshake;
  `westyx_nexus.__version__` reports the installed version.
- Django `westyx_nexus.django.close_client()`, Flask `NexusExtension.close()`.

### Changed

- Every response is read raw with a per-endpoint size limit and a `2 x timeout_seconds` deadline;
  requests ask for identity encoding and a compressed response is refused. No cookie is stored.
- The endpoint must be an `http(s)` origin without credentials, path, query or fragment (plain
  `http` only on loopback); every seconds option refuses `NaN`, infinities, zero, negatives and
  `bool`; `sse_reconnect_cooldown` entries must be positive; `api_key` must be visible ASCII.
- `get_config_as` refuses conversions that change meaning: `bool` takes only a JSON boolean, `int`
  an integer, `float` a finite number, `str` a string. Structured config values are returned as copies.
- `key_type` reports the server's `sk` / `pk` / `wif`; `kind` falls back to the WIF session's
  service kind; one guard refuses `get_secret`, `get_secret_file_path` and every write for a
  frontend service or a public key; `delete_secret_version` requires a positive `int`.
- During a quarantine or a lockdown `sync()`, `evaluate_ab()` and the writes raise without sending.
- The stream waits out a hold instead of ending on a 423, resets its backoff only after 30 s up,
  honours `503 shutting_down`, and coalesces event syncs off the reader; `auth_expiring` renews at
  most once a minute.
- `close()` waits for background work and writes no secret afterwards; request methods then raise
  `NexusClosedError`. File secrets are written atomically before the snapshot that names them is
  published, into a directory whose identity is checked before every write; a forked child never
  removes its parent's files.
- WIF: token files are read through one bounded, non-blocking handle; token values must be
  visible-ASCII strings; `aws_region` must be a commercial region; IMDS needs v2; the Azure IMDS
  audience must be `api://<client-id>`; a refusal from the token exchange propagates; a 401 renews
  the session once and retries; developer credentials match by origin.
- Django creates its client on the first `get_client()` call (no I/O in `ready()`);
  `default_app_config` is removed. Flask and FastAPI refuse a second registration on one app. With
  neither `NEXUS_API_KEY` nor `NEXUS_WIF` the adapters use only the developer credential. Every
  `NexusConfig` field has a `NEXUS_*` setting.
- Extras floors: `django>=5.2`, `flask>=3.1`, `fastapi>=0.115`. `westyx-nexus-openfeature`
  requires `openfeature-sdk>=0.8.2,<0.11` and the core of its own release.
- OpenFeature: the memo is keyed by the targeting key and the attributes, evicts in O(1), follows
  `client.on_change` (emitting `PROVIDER_CONFIGURATION_CHANGED`) and serves client holds as `STALE`;
  float resolution refuses integers beyond +-2^53; `resolve_boolean_details_async` runs network-bound
  evaluations off the event loop.

## [0.19.1] - 2026-11-19

- **OpenFeature `423 service_locked` hold:** uses a timed suppression window (default 5 minutes) matching `environment_disabled`, so `evaluate-ab` recovers automatically once the lockdown is lifted.
- **Stream observer on `423`:** calls `on_fallback(FALLBACK_REASON_SERVICE_LOCKED)` followed by `on_disconnected(NexusServiceLockedError("stream"))` in both sync and async clients.

## [0.19.0] - 2026-11-19

- **HTTP 423 `service_locked`:** adds `NexusServiceLockedError` and `FALLBACK_REASON_SERVICE_LOCKED`; stops SSE reconnects immediately and halts background sync retries until an explicit `sync()` succeeds.
- **OpenFeature provider:** suppresses repeated `evaluate-ab` requests while the service is locked down, serving the cached snapshot as `STALE`.

## [v0.18.1] - 2026-11-12

### Fixed

- The OpenFeature provider stops calling `evaluate_ab` while the environment is switched off: a
  `NexusEnvironmentDisabledError` serves the snapshot as `STALE`, logs one warning, and holds every
  further targeted request - for any identity - for the `addon_suppression` window; a successful
  evaluation clears it. It sent a request for every new identity.

### Changed

- `westyx-nexus-openfeature` requires `westyx-nexus-sdk>=0.18.0`, the first version with
  `NexusEnvironmentDisabledError`.

## [v0.18.0] - 2026-11-12

### Added

- `NexusApiError` (`status_code`, `code`, `operation`) for any status no specific exception
  describes, and `NexusEnvironmentDisabledError` for `403 {"error":"environment_disabled"}` on
  every path, in both clients. While it holds the background refresh and the stream wait five
  minutes between attempts (`FALLBACK_REASON_ENVIRONMENT_DISABLED`); a successful sync clears it.
- `sync_errors` on both clients and `SyncError`: the resources the server did not deliver, each
  logged once as a warning; `NexusConfig.log_sync_errors` turns the warning off.
- The startup summary `nexus: client loaded`, naming the configs, secrets and flags the first sync
  delivered - never a value. `WESTYX_NEXUS_LOG_STARTUP=1` also writes it to stderr on a client
  created without `logger=`.
- `NexusLogger.warning`; a logger without it receives warnings at `info`.
- `LOGGER_NAME`, `LOG_STARTUP_ENV`; Python 3.15 support.

### Changed

- With no `logger=`, the SDK logs through the stdlib `westyx_nexus` logger, which carries a
  `NullHandler`, instead of discarding its records.
- A `429` on the sync path raises `NexusRateLimitedError`, and a quarantine `429` on any path
  raises `NexusQuarantinedError`; a 402 from any endpoint arms the billing throttle.
- `westyx-nexus-openfeature` requires `westyx-nexus-sdk>=0.12.0`, the first version with
  `find_flag`, which the provider calls.
- CI tests Python 3.11 through 3.15 on patch-pinned images.

### Fixed

- Concurrent `NexusClient.sync()` calls apply one at a time, so an older response can no longer
  replace a newer one.
- A stream `401` waits out the cooldown schedule and reconnects; it stopped the stream for the
  life of the client.
- A successful stream connection, and the cooldown, reset the failure count and the backoff.
- A WIF refresh that fails while the session is valid no longer fails the request; an expired
  session with no `api_key` raises `NexusSessionExpiredError` with the refresh error as its
  `__cause__`; a credential that is gone raises `NexusWIFNotConfiguredError` unwrapped.

## [v0.17.0] - 2026-09-30

### Added

- `NexusConfig.base_url` is optional: when `None` or empty, `create()` reads
  `WESTYX_SERVICE_ENDPOINT`, exported as `SERVICE_ENDPOINT_ENV`. A non-`str`
  `base_url` raises `TypeError`.
- Flask and Django adapters: `NEXUS_WIF` setting; `NEXUS_BASE_URL` and
  `NEXUS_API_KEY` are optional, and with neither a key nor `NEXUS_WIF` the adapter
  uses WIF with the default provider.

### Fixed

- `NexusSessionExpiredError` is raised when a WIF session is rejected with no
  `api_key` fallback.

## [v0.16.0] - 2026-08-27

A consumer logger that raises can no longer take down an SDK operation.

### Fixed

- **A custom `logger` whose method raises no longer fails an SDK operation.** Every
  internal log call is contained, so a logging sink that raises - a full disk, a down
  syslog target - is dropped and the read, refresh, or `create()` (sync and async) that
  logged continues. The stream observer was already contained; this extends the same
  guarantee to the logger. The WIF credential source is deliberately not contained - it
  is on the auth path and still surfaces its error.

## [v0.15.0] - 2026-08-21

The async client gains the write API the sync client already had, and a
cross-SDK audit round hardens the transport, the public-key guard and the
dependency floor.

### Added
- **`AsyncNexusClient` has the write API**: `set_secret`, `delete_secret` and `delete_secret_version`, mirroring `NexusClient`. Both clients route every non-success write status through one shared path, so they cannot drift.

### Security
- **The public-key guard reads the backend's `key_type`, not only the key prefix.** A key the server reports as public is refused secrets - and writes - even when it does not carry the `wxp_` prefix; a key is treated as public if either signal says so. `get_secret` still reports the more specific service-kind error first for a `frontend` service.
- **`follow_redirects` is off explicitly on every HTTP client.** A credential-bearing request never replays its auth header to a server-chosen host; a `3xx` is treated as an unexpected status.
- **A snapshot secret value is excluded from `SecretEntry`'s `repr`.** `repr()` feeds `%r` logging, `pprint` and the frame locals a traceback renders (Sentry, Flask and Django debug pages); the value no longer appears in any of them.

### Fixed
- **The SSE line reader is bounded.** A server that never emits a newline can no longer make the client buffer without limit; a single line past 256 KiB drops the stream into the normal reconnect path.
- **The async client no longer does blocking file I/O on the event loop.** `sync()` and `close()` offload the file-secret writes and cleanup to a worker thread.

### Changed
- **Minimum `httpx` is now `>=0.26` (was `>=0.25`).** `httpx` 0.25 pins `httpcore<0.19`, which fails to import on Python 3.14; 0.26 moved to `httpcore` 1.0.x. If you pin `httpx`, move your floor to 0.26.
- **Thread safety and the free-threaded (no-GIL) position are documented** in the README: one client is meant to be shared across threads, the cache swap is lock-guarded, and the immutable snapshot makes lock-free reads safe on free-threaded CPython too.

## [v0.14.0] - 2026-08-10

A typed WIF provider surface, a real extension point for non-OIDC credentials,
and a new `developer` provider for local development.

### Breaking
- **Runtime: `WIFConfig` is keyword-only.** `WIFConfig(True, "kubernetes")` no longer constructs; pass `WIFConfig(enabled=True, provider="kubernetes")`. This is a deliberate one-time change: it lets the field order stay readable as the type grows. Every type-only break below leaves runtime behaviour untouched.
- **Type-only: `WIFConfig.provider` is `WIFProvider | Literal[...] | None`** instead of `str | None`. `WIFProvider` is a `StrEnum`, so its members *are* strings - `provider="aws"` keeps working unchanged at runtime, `WIFProvider.AWS == "aws"` is `True`, and the value serialises and formats exactly as before. A type checker now rejects a value outside the set; a mistyped literal that used to fail at client creation is caught in your editor.
- **Runtime: an invalid `provider` raises `ValueError` at `WIFConfig(...)`** naming the valid values, rather than at client creation. The error type matches the SDK's other configuration checks, so one `except ValueError` around your config code covers all of them.
- **Runtime: `provider="aws_iam"` combined with `token_source` is refused** at `WIFConfig(...)`. `aws_iam` proves identity with a signed STS request and has no OIDC token, so the two cannot both be honoured; the combination previously sent an OIDC body. Supply the whole body with `exchange_payload` if you sign the request yourself.
- **Runtime: the API key and the session token are excluded from `__repr__`.** `repr(config)` renders every other field; the key is no longer among them. This matters because `traceback.TracebackException(capture_locals=True)` - the stdlib mechanism behind Sentry's frame locals, Flask's debug page and Django's technical 500 - calls `repr()` on every local. Anything that parsed `repr(NexusConfig(...))` to recover the key needs to read `config.api_key` instead.

### Added
- **`WIFConfig.exchange_payload`** - build the whole token-exchange body yourself. It receives an `ExchangeContext` (carrying `server_id`, `base_url` and `audience`) and returns the request body, so a credential that is not an OIDC token can be expressed without waiting for the SDK to add a provider for it. `token_source` remains the short path for the common case where your credential *is* a JWT; `exchange_payload` takes precedence when both are set.
- **`ExchangeContext`, `ExchangePayloadSource`, `ExchangeSource`, `TokenSource`, `TokenSourceResult` and `ExchangePayloadResult` are exported** from `westyx_nexus`, so the callbacks the SDK asks for can be named and annotated.
- **`WIFProvider`, `WIFProviderLiteral` and `WIFProviderLike`** are exported. The six `WIF_PROVIDER_*` constants remain, now as aliases of the enum members, and `WIF_PROVIDER_DEVELOPER` joins them.
- **A `developer` WIF provider.** With the credentials written by `westyx dev setup`, an application running on a developer machine authenticates as itself against a WIF-enforced service. The credential is an already-issued Nexus session token used directly as the bearer, so no token exchange takes place. Discovery is `$WESTYX_DEV_TOKEN` first, then the CLI's `dev-credentials.json`, whose entry is selected by matching the SDK's `base_url` host and port; an entry already inside the 60-second pre-emptive refresh window is refused with the command to renew it. It is the last provider `auto` considers, so a cloud identity always wins, and the credentials file is refused if it is a symlink or readable by other users. It needs no extra and no new dependency.

### Fixed
- **`aws_iam` signs the authority the request actually carries.** The `X-Nexus-Server-ID` value is now the `Host` header httpx sends - the scheme's default port dropped, a real port kept, and any userinfo excluded - which is the value the server compares the signature against.

## [v0.13.0] - 2026-08-06

Closes the Python cells of the cross-SDK audit: the file-secret on-disk
contract, billing-402 recovery, an SSE liveness deadline, and configuration
validation.

### Breaking
- **`ttl_seconds=0`, a negative value and a `bool` are rejected at `create()`** with a `ValueError` naming the option (the unit is seconds). These values were previously replaced by the 60 s default silently. Migration: pass `None` (or omit the option) to get the default.

### Security
- **File-type secrets are materialised into a per-client private directory**, created `0700` by `mkdtemp` itself and only when the first file-type secret arrives. Files inside are created `0600` with unlink-then-`O_EXCL`, so the mode is applied on every write - including when something already occupies the target path, which previously kept that file's own permissions. If you materialise file-type secrets on a shared host, rotate them after upgrading.
- **A process-level `atexit` backstop removes materialised secrets when a process exits without `close()`.** One hook serves every client and both framework adapters; `close()` still cleans up eagerly. Deliberately not a signal handler - the SDK never alters how your application responds to Ctrl-C - so a signal-terminated process may still leave files behind.

### Fixed
- **A 402 Payment Required throttles the background refresh instead of ending it.** The SDK retries one sync every five minutes, and any successful sync - a `304 Not Modified` included - clears `billing_overdue`. Previously one 402 stopped background refresh for the life of the process, and a manual `sync()` answered 304 did not recover it; settling the invoice now restores service without a restart.
- **The SSE stream has an idle deadline** - new `stream_idle_timeout` option, default 90 s, sized against the server's 30 s keepalive cadence. Silence past the deadline surfaces as a transport error and the stream reconnects; previously a connection silently reaped by a load balancer blocked the read forever while the SDK reported a healthy stream. Keepalive comments reset the deadline, so a healthy stream is never torn down.
- **A server-supplied quarantine `expires_at` is clamped to 24 hours**, so one absurd timestamp cannot park the background sync for the life of the process.

## [v0.12.0] - 2026-08-03

Per-user flag targeting through the OpenFeature bridge (roadmap E8). The direct
client has supported it since the AB Testing add-on shipped; the bridge accepted
an `EvaluationContext` and ignored it.

### Breaking
- **A boolean OpenFeature evaluation with a targeting key now performs a network call and returns per-user results.** A consumer who has been passing a targeting key - harmlessly ignored until now - starts getting targeted values. Pass a context without a targeting key for the previous uniform behaviour.
- **An OpenFeature boolean evaluation of a flag that is not in the snapshot returns `DEFAULT` + `FLAG_NOT_FOUND`** instead of resolving the caller's default with a successful `STATIC` reason. A mistyped flag key used to be indistinguishable from a flag deliberately turned off.
- **No numeric coercion in the OpenFeature provider.** `resolve_integer_details` and `resolve_float_details` used `int()` / `float()`, so a string config resolved as a number and a boolean resolved as 1 or 0 - `int(True)` is 1, and `bool` is a subclass of `int`. Both now report `TYPE_MISMATCH` for anything that is not the requested type. A JSON integer is still a valid float, and an integral float (`5.0`) is still a valid integer; `2.5` asked for as an integer is not.
- **`evaluate_ab` rejects a non-string attribute value** with `TypeError`, naming the attribute and the type that arrived, before the request is sent. Cohort conditions compare attribute values as strings, so the service answered `400` for these already - the check now says which attribute, at the call site. Values are never stringified: no conversion is lossless, and a coerced value that matches no rule is harder to diagnose than one that was refused. A `None` value is treated as unset and dropped rather than kept as `""`, which could satisfy an `eq ""` rule.

### Added
- **`NexusClient.find_flag(key)` and `AsyncNexusClient.find_flag(key)`** return the flag's `is_active` state, or `None` when the flag is not in the cache at all. `get_flag` collapses "absent" and "present and off" into one boolean, which is not enough for a caller that has to tell them apart; `get_flag` is now expressed in terms of `find_flag` so the two cannot drift.
- **Per-user targeting in `NexusProvider`.** With a targeting key in the evaluation context the flag is resolved through the AB Testing add-on, so its rollout percentage and cohort rules apply to that identity. One request serves every flag the snapshot knows for that identity, results are memoised per identity and flag, and concurrent evaluations for one identity coalesce into a single request. Requests are chunked at the endpoint's 200-key limit. A failed request serves the snapshot value with the `STALE` reason rather than an error, because an error resolution makes the OpenFeature SDK return the caller's default - which would report `false` for a flag that is genuinely on. A project without the add-on gets `STATIC` from the snapshot and is not called again for five minutes; that suppression expires on its own and any success clears it, so buying the add-on takes effect without a restart.
- **`NexusProviderOptions`** - `targeting_ttl` (default 30 s), `max_targeting_keys` (default 10 000, evicted expired-first) and `addon_suppression` (default 5 min). A value that cannot work is rejected at construction naming the option: a `targeting_ttl` of 0 accepted quietly would turn every evaluation into a network call.
- **`NexusProvider` takes an optional `logging.Logger`.** A dropped context attribute and a failed targeted request are both worth saying out loud, and neither is an evaluation error.

### Fixed
- **The provider no longer documents a false premise.** Its module docstring said `EvaluationContext` is ignored because "Nexus has no per-user flag targeting". The first half stopped being true with this release; the second was never true.
- **The targeting key is not also sent as a cohort attribute.** An evaluation context exposes it as an attribute as well, so it would have travelled both in its own request field and as an attribute named `targetingKey`.

## [v0.11.0] - 2026-07-27

A correctness and type-safety release. No public API breaks; several paths
that were silently wrong now behave as documented.

### Fixed
- **A misconfigured `sse_reconnect_cooldown` killed the SSE stream.** The reconnect path caught the schedule parser's error and handled it by calling `logger.warning(...)` - a method `NexusLogger` does not define - so the handler itself raised `AttributeError` and took the stream worker down. The schedule is now resolved once at construction: an invalid value raises `ValueError` naming the offending input at `create()`, so it surfaces immediately instead of on the first 429 hours later. `sse_reconnect_cooldown=True` is rejected rather than read as one minute (`bool` is an `int` subclass).
- **`AsyncNexusClient` ignored `sse_reconnect_cooldown` entirely**, and both of its terminal SSE branches - a 429 with no `Retry-After`, and three consecutive transport errors - ended the stream instead of scheduling a reconnect. An async consumer was permanently degraded to TTL polling by a transient network blip. Both branches now wait out the configured schedule and reconnect, matching `NexusClient`.
- **The SSE client had no connect timeout.** `timeout=None` correctly lifted the read deadline for a long-lived stream, but also removed the connect, write and pool deadlines - a TCP connect to a black-holed endpoint hung indefinitely with no error and no reconnect. Only the read leg is unbounded now; the rest use `NexusConfig.timeout_seconds`.
- **A faulting stream observer vanished silently.** A consumer callback that raised was absorbed with no trace anywhere. Per the OpenTelemetry error-handling specification - callbacks MUST be handled, and a suppressed error SHOULD be logged - the fault is now reported with the hook name and the original exception, while still never breaking the SDK.

### Security
- **File-type secrets are written `0600`, owner-only.** The mode is applied at creation rather than by a chmod afterwards, so there is no window in which the file exists with looser permissions, and `O_NOFOLLOW` refuses a symlink planted at the target path. On Windows the file inherits the temp directory ACL, as before. If you materialise file-type secrets on a shared host, rotate them after upgrading.
- **Each client scopes its materialised paths with an instance id**, so two clients in one process holding the same secret get separate files and one client's `close()` cannot remove the other's.
- **No `assert` in shipped code.** Preconditions in `_refresh_session_locked` now raise `NexusWIFTokenExchangeFailedError`, which survives `python -O` (that flag strips asserts). A test walks the AST of every shipped module and fails on any `assert`.

### Added
- **`py.typed` markers** on both `westyx_nexus` and `nexus_openfeature` (PEP 561). Type checkers previously ignored the SDK's annotations entirely - consumers running mypy or pyright got `Any` for every SDK call.
- Full type coverage: `mypy --strict` and `pyright` both report zero errors. Generic parameters filled in throughout (including the public `NexusConfig.sse_reconnect_cooldown`), both context managers return `Self`, and the OpenFeature provider's five `resolve_*_details` overrides annotate `EvaluationContext | None`.

### Changed
- `ruff`, `mypy`, `pyright` and `bandit` are configured in `pyproject.toml` and gate CI in a lint stage. Previously none of them ran in the pipeline and none had project configuration.
- The test job runs across Python 3.11, 3.12, 3.13 and 3.14 - every version the package advertises. It previously ran on 3.12 alone.
- `mypy`, `pyright`, `ruff` and `bandit` added to the `dev` extra.

## [v0.10.0] - 2026-07-05

### Changed
- Version alignment across the Westyx Nexus SDK suite.

## [v0.9.0] - 2026-07-03

### Added
- **`aws_iam` WIF provider (AWS IAM Caller Identity)** - authenticates non-EKS AWS compute (ECS/Fargate, Lambda, plain EC2) that has IAM credentials but no OIDC token. The SDK SigV4-signs an STS `GetCallerIdentity` request with `botocore` (never sent to AWS) and posts it to `/v1/auth/token-exchange`; Nexus replays it against a pinned STS endpoint to prove your IAM role. The signed `X-Nexus-Server-ID` is your service's own `base_url` host, so a captured request is valid for that one service only - nothing to configure. Select it explicitly with `provider="aws_iam"` (it is never auto-detected). Region resolves from `WIFConfig.aws_region`, then `AWS_REGION` / the standard AWS chain, then the EC2 IMDS instance region.
- `botocore` is an optional extra: `pip install 'westyx-nexus-sdk[aws-iam]'`. Selecting `aws_iam` without it installed raises an actionable `NexusWIFNotConfiguredError` naming the exact install command.
- `WIFConfig.aws_region` field and the `WIF_PROVIDER_AWS_IAM` constant.

### Security
- **https enforcement** - `NexusClient.create` / `AsyncNexusClient.create` now reject a non-`https` `base_url` at construction (loopback hosts - `localhost`, `127.0.0.0/8`, `::1` - remain allowed for development), so the OIDC token and returned session JWT never travel over cleartext.
- **Azure IMDS audience guard (F-1A)** - the Azure IMDS path now refuses the generic default audience (`westyx-nexus` / empty) and requires `WIFConfig.audience` set to your app registration's Application ID URI (`api://<client-id>`). The projected federated token file (`$AZURE_FEDERATED_TOKEN_FILE`, AKS Workload Identity) is preferred when present, in which case no audience is needed.
- **Probe-based auto-detect** - auto-detection now stats the Kubernetes / AWS IRSA / Azure federated token files and probes the GCP and Azure metadata servers with a short (~1 s) timeout, instead of trusting stale environment variables. `aws_iam` is deliberately excluded from auto-detect.
- **`expires_in` guard** - a missing/zero/negative `expires_in` in the token-exchange response is floored to a sane minimum (and absurd values are capped), preventing a session-refresh storm.
- **Bounded reads** - metadata/IMDS response reads are capped at 64 KiB and the token-exchange response read at 1 MiB.
- Metadata/IMDS HTTP clients now refuse system/environment proxies (`trust_env=False`) and do not follow redirects.
- **`httpx.Client` leak fixed** - the GCP and Azure metadata clients were module-level `httpx.Client` instances that were never closed; each metadata call now uses a context-managed, short-lived client.
- **Async client no longer blocks the event loop** - `AsyncNexusClient` previously invoked synchronous GCP/Azure metadata (and now `aws_iam` STS signing) sources directly on the event loop; these blocking sources are now offloaded to a worker thread via `run_in_executor`.

### Tests
- New `tests/test_wif.py` WIF suite (mirrors the Go reference): per-provider token sources against a local mock metadata server, auto-detect precedence, the Azure audience guard, the `aws_iam` signed payload shape, the SigV4 known-answer vectors (full-equality against both static and temporary-credential vectors), https enforcement, the `expires_in` clamp, the bounded metadata read, and the async off-loop offloading.

## [v0.8.0] - 2026-06-16

### Added
- `westyx-nexus-openfeature` sub-package: `NexusProvider` implements the OpenFeature `AbstractProvider` interface, delegating boolean evaluations to `NexusClient.get_flag` and string/integer/float/object evaluations to `NexusClient.get_config`. Missing keys return `FLAG_NOT_FOUND`; type mismatches return `TYPE_MISMATCH`. `EvaluationContext` is ignored (Nexus has no per-user targeting). All successful evaluations return `Reason.STATIC`.


## [v0.5.1] - 2026-06-03

### Security
- Server response bodies are no longer embedded in exception messages (all HTTP error paths now report status codes only).
- File-type secret temp file paths now hash the key name with SHA-256; the key name is never visible on the filesystem.
- `NexusSecretNotFoundError` message truncates the key name to 128 characters.
- All WIF token sources (Kubernetes, AWS, GCP, Azure) now strip whitespace from returned token strings, preventing silent auth failures from trailing newlines.
- `_auth_headers()` now checks session expiry at call time and falls back immediately when the session has lapsed, rather than serving an already-expired token.

### Fixed
- `asyncio.get_event_loop()` (deprecated since Python 3.10) replaced with `asyncio.get_running_loop()` in `AsyncNexusClient` at all three call sites.
- `AsyncNexusClient` and `NexusClient` now refresh the WIF session before each SSE reconnect attempt; previously an expired session during a reconnect backoff caused a permanent fall-through to TTL polling instead of reconnecting.
- Django and Flask adapters now include an explicit WIF limitation note in the error raised when `NEXUS_API_KEY` is absent.
- Transport error messages are now generic; the original exception is preserved as `__cause__` for debugging.
- `NexusQuarantinedError` raised during background sync is now silently suppressed (the quarantine deadline is already set); previously it was logged as an unexpected error.
- Applies to both `NexusClient` (sync) and `AsyncNexusClient`.

### Changed
- **Python minimum version raised from 3.10 to 3.11.** Python 3.10 reaches EOL in October 2026.
- GCP and Azure IMDS `httpx.Client` instances are now created once per token-source lifetime and reused across token refreshes.
- Python 3.14 added to package classifiers.
- CI now runs tests on every merge request and `main` branch push (previously tests only ran on tag pushes).
- CI trigger regex hardened with `$` end anchor.
- `publish:gitlab-pypi` restricted to commits reachable from `origin/main` via `git merge-base` ancestry check.

### Breaking changes
- **Python 3.10 is no longer supported.** Upgrade to Python 3.11 or later.

## [v0.5.0] - 2026-06-01

### Added
- `set_secret(key, value, secret_type)`: creates or updates a secret via `POST /v1/secrets`. SK key only - raises `NexusPublicKeyError` for PK keys.
- `delete_secret(key)`: deletes all versions of a secret via `DELETE /v1/secrets/:key`. SK key only.
- `delete_secret_version(key, version)`: deletes a specific version via `DELETE /v1/secrets/:key?version=N`. SK key only.
- `NexusRateLimitedError`: raised on 429 responses from write endpoints.

## [v0.4.0] - 2026-05-28

### Added
- `NexusQuarantinedError`: raised when server returns 429 with quarantine body (`{"error":"quarantined"}`)
- `on_quarantined(reason: str, expires_at: datetime)` callback on `NexusObserver` protocol

### Changed
- Path prefix updated from `/api/v1/` to `/v1/` for all endpoints (sync, stream, token-exchange, evaluate-ab)
- Stream: on quarantine 429, SDK sleeps until `expires_at` then reconnects without incrementing failure counter
- Sync: quarantine guard prevents background refresh until `expires_at` elapses

### Removed
- `is_public` field removed from `ConfigEntry` dataclass (backend dropped this field)

## [v0.3.1] - 2026-05-13

### Added
- The SSE stream now honors the `Retry-After` header on 429 responses: when the header is present and parseable, the SDK waits the indicated duration (clamped to 5–300 seconds), emits `on_fallback(FALLBACK_REASON_RATE_LIMITED)`, and reconnects automatically without incrementing the transport-failure counter. Both the async (`AsyncNexusClient`) and sync (`NexusClient`) clients implement this symmetrically.
- When the 429 response has no parseable `Retry-After` header, the historical terminate-on-429 + TTL-polling fallback behaviour is preserved.

## [v0.3.0]

- AB testing batch evaluation, file-type secrets.

## [v0.2.0]

- Workload identity (WIF), observer hooks, 402 billing, service kind, split HTTP clients.

## [v0.1.0]

- Initial Python SDK release.
