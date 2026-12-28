from node_agent.cli.commands.config import _coerce_value
from node_agent.cli.commands.config import app
from node_agent.cli.shared import tomllib
from typer.testing import CliRunner
import pytest


def test_trusted_download_hosts_is_a_string_safe_setting():
    assert (
        _coerce_value("safe.trusted_download_hosts", "host.docker.internal:9000")
        == "host.docker.internal:9000"
    )


def test_insecure_download_switch_remains_boolean():
    assert _coerce_value("safe.allow_insecure_trusted_download_http", "true") is True


@pytest.mark.parametrize("owner", ["fixture-cache-a", "fixture-cache-b"])
def test_cache_profile_set_uses_shared_toml_parser(tmp_path, owner):
    root = tmp_path.resolve()
    config = root / "config.toml"
    config.write_text(f'# kept comment\n[plugin_runtime]\ndata_root = "{root / "runtime"}"\n', encoding="utf-8")
    cache = root / "venv-cache"
    result = CliRunner().invoke(app, ["cache-profile-set", owner,
        "--path", str(cache), "--max-gib", "12", "--force", "--config", str(config)])
    assert result.exit_code == 0, result.output
    text = config.read_text(encoding="utf-8")
    assert "# kept comment" in text
    profiles = tomllib.loads(text)["plugin_runtime"]["cache_profiles"]
    assert set(profiles) == {owner}
    profile = profiles[owner]
    assert profile == {"path": str(cache), "ttl_hours": 24, "max_entries": 4, "max_gib": 12, "retention": "reuse"}
