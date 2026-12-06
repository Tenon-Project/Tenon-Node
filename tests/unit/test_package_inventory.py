from types import SimpleNamespace
from unittest.mock import patch

from node_agent.services.package_inventory import collect_package_inventory


def test_package_inventory_uses_fixed_apt_argv_and_normalizes_entries():
    profile = SimpleNamespace(
        os_family="linux",
        package_manager="apt-get",
        reboot_required=False,
    )
    with patch("node_agent.services.package_inventory.detect_system_profile", return_value=profile), patch(
        "node_agent.services.package_inventory.subprocess.run",
        return_value=SimpleNamespace(returncode=0, stdout=b"bash\t5.2\ncoreutils\t9.1\n"),
    ) as run:
        result = collect_package_inventory()
    assert run.call_args.args[0] == ("dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n")
    assert result["packages"] == [
        {"name": "bash", "version": "5.2", "source": "apt-get"},
        {"name": "coreutils", "version": "9.1", "source": "apt-get"},
    ]


def test_package_inventory_rejects_failed_fixed_command():
    profile = SimpleNamespace(os_family="linux", package_manager="apt-get", reboot_required=False)
    with patch("node_agent.services.package_inventory.detect_system_profile", return_value=profile), patch(
        "node_agent.services.package_inventory.subprocess.run",
        return_value=SimpleNamespace(returncode=2, stdout=b""),
    ):
        try:
            collect_package_inventory()
        except ValueError as exc:
            assert "失败" in str(exc)
        else:
            raise AssertionError("failed package command must not produce an inventory")
