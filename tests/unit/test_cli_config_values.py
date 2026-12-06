from node_agent.cli.commands.config import _coerce_value


def test_trusted_download_hosts_is_a_string_safe_setting():
    assert (
        _coerce_value("safe.trusted_download_hosts", "host.docker.internal:9000")
        == "host.docker.internal:9000"
    )


def test_insecure_download_switch_remains_boolean():
    assert _coerce_value("safe.allow_insecure_trusted_download_http", "true") is True
