"""mqtt_demo/config.py refuses an unresolved pass:// MQTT_PASS.

Its own .env loader does not resolve references, so the text would reach the
broker as a password. The error names the key and the run-env.sh command,
never the value. Every value here is fake.
"""

from __future__ import annotations

import pytest

from mqtt_demo import config


def test_a_reference_is_refused_without_its_value(monkeypatch):
    monkeypatch.setenv("MQTT_PASS", "pass://Vault/Item/field")

    with pytest.raises(SystemExit) as raised:
        config._no_reference("MQTT_PASS")

    message = str(raised.value)
    assert "MQTT_PASS" in message and "run-env.sh" in message
    assert "Vault/Item" not in message


def test_a_literal_value_passes(monkeypatch):
    monkeypatch.setenv("MQTT_PASS", "fake-literal")

    assert config._no_reference("MQTT_PASS") == "fake-literal"


@pytest.mark.parametrize("value", [None, ""])
def test_an_unset_or_empty_value_is_none(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("MQTT_PASS", raising=False)
    else:
        monkeypatch.setenv("MQTT_PASS", value)

    assert config._no_reference("MQTT_PASS") is None
