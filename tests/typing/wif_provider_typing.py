"""Type-checker assertions for the WIF provider surface.

Checked by mypy and pyright in CI, never executed. Under ``mypy --strict`` an
unnecessary ``# type: ignore`` is an error, so each ignore below asserts that
the line really is rejected - if the union ever loosens, this file fails.
"""

from __future__ import annotations

from typing import get_args

from westyx_nexus import (
    ExchangeContext,
    ExchangePayloadResult,
    WIFConfig,
    WIFProvider,
    WIFProviderLiteral,
)

# Accepted: the enum member and the equivalent literal string.
_enum_ok = WIFConfig(enabled=True, provider=WIFProvider.KUBERNETES)
_str_ok = WIFConfig(enabled=True, provider="kubernetes")
_dev_ok = WIFConfig(enabled=True, provider="developer")

# Rejected: a value outside the closed set.
_bad = WIFConfig(enabled=True, provider="kubernets")  # type: ignore[arg-type]


# The escape hatch for a provider name that only exists at runtime: this both
# validates at runtime and type-checks, because WIFProvider(...) returns a member.
def from_runtime(name: str) -> WIFConfig:
    return WIFConfig(enabled=True, provider=WIFProvider(name))


# A non-OIDC credential, expressed without importing anything the SDK hides.
def sign_my_own(ctx: ExchangeContext) -> ExchangePayloadResult:
    return {"provider": "aws_iam", "aws_sts_request": {"headers": {}, "body": ctx.server_id}}


_custom = WIFConfig(enabled=True, exchange_payload=sign_my_own)


# A bare lambda satisfies the Protocol - the parameter is positional-only, so
# the parameter name is irrelevant.
_lambda = WIFConfig(enabled=True, exchange_payload=lambda c: {"oidc_token": c.audience})

# The two spellings of the provider set must stay in step.
_parity: bool = set(get_args(WIFProviderLiteral)) == {m.value for m in WIFProvider}
