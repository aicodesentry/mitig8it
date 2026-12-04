"""`SANDBOX_DRIVER` has to mean the same thing to the HTTP broker and the in-process broker.

Before `src/sandbox/drivers.py` existed it did not: `broker_app` read the variable while the
in-process broker always built the local subprocess driver, so setting `SANDBOX_DRIVER` for the
in-process broker changed nothing and its evidence stayed `development_unverified`.
"""
from __future__ import annotations

import pytest

from src.sandbox import (
    INPROCESS_BROKER_WARNING,
    BrokerConfigurationError,
    InProcessSandboxBroker,
    LocalSubprocessDriver,
    create_sandbox_broker,
)
from src.sandbox import drivers as drivers_module
from src.sandbox.drivers import DRIVER_KINDS, DriverSelectionError, build_driver, selected_driver_kind


class FakeKubernetesDriver:
    verification_level = "independent_sandbox"


@pytest.fixture
def fake_kubernetes(monkeypatch):
    """The Kubernetes driver needs cluster credentials to construct; the selection logic does not."""
    from src.sandbox import kubernetes_driver

    monkeypatch.setattr(kubernetes_driver, "KubernetesJobDriver", FakeKubernetesDriver)
    return FakeKubernetesDriver


def test_the_two_drivers_are_the_whole_set():
    assert DRIVER_KINDS == ("kubernetes", "local")
    assert not hasattr(drivers_module, "CLOUD_RUN_JOB_DRIVER")


def test_the_strongest_isolation_is_the_default_where_nothing_is_configured(monkeypatch):
    monkeypatch.delenv("SANDBOX_DRIVER", raising=False)
    assert selected_driver_kind() == "kubernetes"
    assert selected_driver_kind("local") == "local", "the in-process broker keeps its own weaker default"


def test_an_explicit_driver_beats_either_default(monkeypatch):
    monkeypatch.setenv("SANDBOX_DRIVER", "kubernetes")
    assert selected_driver_kind() == "kubernetes"
    assert selected_driver_kind("local") == "kubernetes"


@pytest.mark.parametrize("value", ["docker", "cloud_run_job"])
def test_an_unknown_driver_is_refused_rather_than_guessed(monkeypatch, value):
    monkeypatch.setenv("SANDBOX_DRIVER", value)
    with pytest.raises(DriverSelectionError) as failure:
        selected_driver_kind()
    assert "kubernetes, local" in str(failure.value)


def test_the_removed_cloud_run_job_driver_cannot_be_built():
    with pytest.raises(DriverSelectionError):
        build_driver("cloud_run_job")


@pytest.mark.parametrize("variable", ["DEPLOY_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV"])
def test_the_local_driver_is_still_refused_in_production(monkeypatch, variable):
    for name in ("DEPLOY_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, "production")
    with pytest.raises(DriverSelectionError, match="prohibited in production"):
        build_driver("local")


def test_the_kubernetes_driver_is_built_from_the_environment(monkeypatch, fake_kubernetes):
    monkeypatch.setenv("SANDBOX_DRIVER", "kubernetes")
    assert isinstance(build_driver(), fake_kubernetes)


def test_the_inprocess_broker_honours_the_driver_variable(monkeypatch, fake_kubernetes):
    monkeypatch.setenv("SANDBOX_BROKER_MODE", "inprocess")
    monkeypatch.setenv("SANDBOX_DRIVER", "kubernetes")
    broker = create_sandbox_broker()
    assert isinstance(broker, InProcessSandboxBroker)
    assert isinstance(broker.driver, fake_kubernetes)


def test_the_inprocess_broker_still_defaults_to_the_development_driver(monkeypatch, caplog):
    monkeypatch.setenv("SANDBOX_BROKER_MODE", "inprocess")
    monkeypatch.delenv("SANDBOX_DRIVER", raising=False)
    with caplog.at_level("WARNING"):
        broker = create_sandbox_broker()
    assert isinstance(broker.driver, LocalSubprocessDriver)
    assert any(INPROCESS_BROKER_WARNING in record.message for record in caplog.records)


@pytest.mark.parametrize("value", ["docker", "cloud_run_job"])
def test_the_inprocess_broker_refuses_an_unknown_driver(monkeypatch, value):
    monkeypatch.setenv("SANDBOX_BROKER_MODE", "inprocess")
    monkeypatch.setenv("SANDBOX_DRIVER", value)
    with pytest.raises(BrokerConfigurationError):
        create_sandbox_broker()
