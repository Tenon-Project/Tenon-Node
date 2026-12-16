from __future__ import annotations

from unittest.mock import patch

from node_agent.services.system_management.detector import CapabilityProbe


def test_linux_prefers_active_firewalld_over_nft_implementation() -> None:
    def run(argv: tuple[str, ...], _timeout: int):
        if argv == ("firewall-cmd", "--state"):
            return 0, "running\n", ""
        if argv == ("nft", "list", "ruleset"):
            return 0, "table inet firewalld {}", ""
        if argv == ("iptables", "-V"):
            return 0, "iptables v1.8.9 (nf_tables)", ""
        if argv == ("systemctl", "is-system-running"):
            return 0, "running", ""
        return 127, "", ""

    probe = CapabilityProbe(which=lambda name: f"/usr/bin/{name}", run=run)
    with patch("node_agent.services.system_management.detector.platform.system", return_value="Linux"), patch(
        "node_agent.services.system_management.detector.Path.exists", return_value=True
    ), patch("node_agent.services.system_management.detector._os_release", return_value={"ID": "rocky", "VERSION_ID": "9"}), patch(
        "node_agent.services.system_management.detector.os.geteuid", return_value=0, create=True
    ):
        report = probe.detect(refresh=True)

    assert report.service_backend == "systemd"
    assert report.firewall_backend == "firewalld"


def test_linux_refuses_multiple_active_firewall_management_planes() -> None:
    def run(argv: tuple[str, ...], _timeout: int):
        if argv == ("firewall-cmd", "--state"):
            return 0, "running", ""
        if argv == ("ufw", "status"):
            return 0, "Status: active", ""
        if argv == ("systemctl", "is-system-running"):
            return 0, "running", ""
        return 127, "", ""

    probe = CapabilityProbe(which=lambda name: f"/usr/bin/{name}", run=run)
    with patch("node_agent.services.system_management.detector.platform.system", return_value="Linux"), patch(
        "node_agent.services.system_management.detector.Path.exists", return_value=True
    ), patch("node_agent.services.system_management.detector._os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}), patch(
        "node_agent.services.system_management.detector.os.geteuid", return_value=0, create=True
    ):
        report = probe.detect(refresh=True)

    assert report.firewall_backend == ""
    assert "backend_not_detected_multiple_active" in report.reasons


def test_windows_uses_sc_fallback_without_powershell() -> None:
    probe = CapabilityProbe(which=lambda name: "C:/Windows/System32/sc.exe" if name == "sc.exe" else None)

    report = probe._windows()

    assert report.service_backend == "windows_sc"
    assert "powershell_unavailable" in report.reasons
    assert "detail" in report.service_operations
    assert "list" not in report.service_operations


def test_windows_requires_real_netsecurity_and_active_store_checks() -> None:
    def run(argv: tuple[str, ...], _timeout: int):
        command = argv[-1]
        if "Get-CimInstance" in command:
            return 0, "Get-Service\nGet-CimInstance\nStart-Service\nStop-Service\nRestart-Service\nSet-Service\n", ""
        if "Get-Command Get-NetFirewallRule" in command:
            return 0, "Get-NetFirewallRule\nNew-NetFirewallRule\nRemove-NetFirewallRule\nSet-NetFirewallRule\nGet-NetFirewallProfile\nGet-NetFirewallPortFilter\nSet-NetFirewallPortFilter\nGet-NetFirewallAddressFilter\nSet-NetFirewallAddressFilter\n", ""
        if "Get-NetFirewallProfile" in command:
            return 0, '[{"Name":"Domain","Enabled":true}]', ""
        if "PolicyStore ActiveStore" in command:
            return 0, '{"Count":12}', ""
        if "Get-Service MpsSvc" in command:
            return 0, '{"Status":"Running"}', ""
        return 127, "", ""

    with patch.object(CapabilityProbe, "_windows_elevated", return_value=True):
        report = CapabilityProbe(which=lambda name: "powershell.exe" if name == "powershell" else None, run=run)._windows()

    assert report.service_backend == "windows_scm"
    assert report.firewall_backend == "windows_defender"
    assert "create" in report.firewall_capabilities


def test_windows_defender_service_stopped_is_not_advertised() -> None:
    def run(argv: tuple[str, ...], _timeout: int):
        command = argv[-1]
        if "Get-CimInstance" in command:
            return 0, "Get-Service\nGet-CimInstance\nStart-Service\nStop-Service\nRestart-Service\nSet-Service\n", ""
        if "Get-Command Get-NetFirewallRule" in command:
            return 0, "Get-NetFirewallRule\nNew-NetFirewallRule\nRemove-NetFirewallRule\nSet-NetFirewallRule\nGet-NetFirewallProfile\nGet-NetFirewallPortFilter\nSet-NetFirewallPortFilter\nGet-NetFirewallAddressFilter\nSet-NetFirewallAddressFilter\n", ""
        if "Get-NetFirewallProfile" in command:
            return 0, '{"Enabled":true}', ""
        if "PolicyStore ActiveStore" in command:
            return 0, '{"Count":1}', ""
        if "Get-Service MpsSvc" in command:
            return 0, '{"Status":"Stopped"}', ""
        return 127, "", ""

    with patch.object(CapabilityProbe, "_windows_elevated", return_value=True):
        report = CapabilityProbe(which=lambda name: "powershell.exe" if name == "powershell" else None, run=run)._windows()

    assert report.firewall_backend == ""
    assert "windows_defender_service_stopped" in report.reasons


def test_windows_powershell_5_1_enum_status_and_profile_enabled() -> None:
    """PowerShell 5.1 将 Status 序列化为 4、Enabled 序列化为 1/0。"""

    def run(argv: tuple[str, ...], _timeout: int):
        command = argv[-1]
        if "Get-CimInstance" in command:
            return 0, "Get-Service\nGet-CimInstance\nStart-Service\nStop-Service\nRestart-Service\nSet-Service\n", ""
        if "Get-Command Get-NetFirewallRule" in command:
            return 0, "Get-NetFirewallRule\nNew-NetFirewallRule\nRemove-NetFirewallRule\nSet-NetFirewallRule\nGet-NetFirewallProfile\nGet-NetFirewallPortFilter\nSet-NetFirewallPortFilter\nGet-NetFirewallAddressFilter\nSet-NetFirewallAddressFilter\n", ""
        if "Get-NetFirewallProfile" in command:
            return 0, '[{"Name":"Domain","Enabled":1},{"Name":"Private","Enabled":0},{"Name":"Public","Enabled":1}]', ""
        if "PolicyStore ActiveStore" in command:
            return 0, '{"Count":3}', ""
        if "Get-Service MpsSvc" in command:
            return 0, '{"Status":4}', ""
        return 127, "", ""

    with patch.object(CapabilityProbe, "_windows_elevated", return_value=True):
        report = CapabilityProbe(which=lambda name: "powershell.exe" if name == "powershell" else None, run=run)._windows()

    assert report.firewall_backend == "windows_defender"
    assert "windows_defender_disabled" in report.reasons
    assert "windows_defender_service_stopped" not in report.reasons


def test_windows_powershell_5_1_stopped_status_enum() -> None:
    """Status=1（Stopped）不得被当作运行中。"""

    def run(argv: tuple[str, ...], _timeout: int):
        command = argv[-1]
        if "Get-CimInstance" in command:
            return 0, "Get-Service\nGet-CimInstance\nStart-Service\nStop-Service\nRestart-Service\nSet-Service\n", ""
        if "Get-Command Get-NetFirewallRule" in command:
            return 0, "Get-NetFirewallRule\nNew-NetFirewallRule\nRemove-NetFirewallRule\nSet-NetFirewallRule\nGet-NetFirewallProfile\nGet-NetFirewallPortFilter\nSet-NetFirewallPortFilter\nGet-NetFirewallAddressFilter\nSet-NetFirewallAddressFilter\n", ""
        if "Get-NetFirewallProfile" in command:
            return 0, '[{"Name":"Domain","Enabled":1}]', ""
        if "PolicyStore ActiveStore" in command:
            return 0, '{"Count":1}', ""
        if "Get-Service MpsSvc" in command:
            return 0, '{"Status":1}', ""
        return 127, "", ""

    with patch.object(CapabilityProbe, "_windows_elevated", return_value=True):
        report = CapabilityProbe(which=lambda name: "powershell.exe" if name == "powershell" else None, run=run)._windows()

    assert report.firewall_backend == ""
    assert "windows_defender_service_stopped" in report.reasons


def test_nftables_does_not_advertise_internal_recovery_as_user_rollback() -> None:
    assert "rollback" not in CapabilityProbe._firewall_capabilities("nftables")


def test_linux_non_root_is_read_only_even_when_sudo_is_present() -> None:
    def run(argv: tuple[str, ...], _timeout: int):
        if argv == ("systemctl", "is-system-running"):
            return 0, "running", ""
        if argv == ("nft", "list", "ruleset"):
            return 0, "table inet filter {}", ""
        if argv == ("nft", "-a", "-j", "list", "ruleset"):
            return 0, '{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input"}},{"chain":{"family":"inet","table":"filter","name":"output","type":"filter","hook":"output"}}]}', ""
        return 127, "", ""

    probe = CapabilityProbe(which=lambda name: f"/usr/bin/{name}", run=run)
    with patch("node_agent.services.system_management.detector.platform.system", return_value="Linux"), patch(
        "node_agent.services.system_management.detector.Path.exists", return_value=True
    ), patch("node_agent.services.system_management.detector._os_release", return_value={"ID": "alpine", "VERSION_ID": "3.20"}), patch(
        "node_agent.services.system_management.detector.os.geteuid", return_value=1000, create=True
    ):
        report = probe.detect(refresh=True)

    assert "start" not in report.service_operations
    assert "create" not in report.firewall_capabilities
    assert "permission_denied" in report.reasons
