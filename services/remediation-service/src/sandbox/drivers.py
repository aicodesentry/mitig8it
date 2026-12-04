"""One place that turns `SANDBOX_DRIVER` into a driver.

The HTTP broker and the in-process broker both have to honour the same variable. They did
not: `broker_app` read it while the in-process broker always built the local subprocess
driver, so setting `SANDBOX_DRIVER` for the in-process broker changed nothing. Both now come
through here.

Every import is deferred, so the local driver path does not need `kubernetes`.
"""
from __future__ import annotations

import os
from typing import Any

KUBERNETES_DRIVER = "kubernetes"
LOCAL_DRIVER = "local"
DRIVER_KINDS = (KUBERNETES_DRIVER, LOCAL_DRIVER)


class DriverSelectionError(ValueError):
    pass


def validate_driver_kind(kind: str) -> str:
    if kind not in DRIVER_KINDS:
        raise DriverSelectionError(f"SANDBOX_DRIVER must be one of {', '.join(DRIVER_KINDS)}")
    production = any(os.getenv(name, "").strip().lower() in {"production", "prod"}
                     for name in ("DEPLOY_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV"))
    if kind == LOCAL_DRIVER and production:
        raise DriverSelectionError("SANDBOX_DRIVER=local is prohibited in production; configure an isolated sandbox")
    return kind


def selected_driver_kind(default: str = KUBERNETES_DRIVER) -> str:
    """The configured driver, or `default` when `SANDBOX_DRIVER` is unset.

    The broker's default stays `kubernetes`: where two drivers are equally configured, the
    strongest isolation wins. The in-process broker passes `local` instead, because that is
    what it has always built and a process with no broker trust boundary must not silently
    acquire a cluster one. Either way an explicit `SANDBOX_DRIVER` decides.
    """
    kind = os.getenv("SANDBOX_DRIVER", default).strip().lower() or default
    return validate_driver_kind(kind)


def build_driver(kind: str | None = None) -> Any:
    """Constructs the selected driver. `local` is development only and says so when it starts."""
    selected = validate_driver_kind(kind) if kind is not None else selected_driver_kind()
    if selected == LOCAL_DRIVER:
        from .local_driver import LocalSubprocessDriver

        return LocalSubprocessDriver()
    from .kubernetes_driver import KubernetesJobDriver

    return KubernetesJobDriver()
