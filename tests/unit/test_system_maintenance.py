from __future__ import annotations

import asyncio
from collections import OrderedDict
from pathlib import Path
import socket
import sys
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from node_agent.services.system_maintenance.service import (
    MaintenanceExecutionError,
    PackageManagerAdapter,
    SystemMaintenanceExecutor,
    SystemProfile,
    _read_os_release,
    _linux_package_manager,
    _parse_softwareupdate_output,
    _parse_package_search_output,
    _parse_package_listing_output,
    _redact_output,
    _capabilities_for_manager,
    _success_exit_codes,
    _execution_environment,
    _repository_configuration,
    _repository_endpoint_from_line,
    _probe_repositories,
    _windows_update_status,
    detect_system_profile,
)


def test_os_release_parser_reads_supported_linux_fields(tmp_path: Path) -> None:
    release = tmp_path / "os-release"
    release.write_text('ID=ubuntu\nID_LIKE="debian"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n', encoding="utf-8")

    assert _read_os_release((release,))["ID"] == "ubuntu"
    assert _read_os_release((release,))["ID_LIKE"] == "debian"


@pytest.mark.parametrize(
    ("manager", "operation", "packages", "expected"),
    [
        ("apt-get", "install_packages", ("curl",), ("apt-get", "-y", "install", "curl")),
        ("apt-get", "refresh_package_metadata", (), ("apt-get", "update")),
        ("dnf", "upgrade_all_packages", (), ("dnf", "-y", "upgrade")),
        ("dnf5", "refresh_package_metadata", (), ("dnf5", "makecache")),
        ("zypper", "release_upgrade", (), ("zypper", "--non-interactive", "dup")),
        ("zypper", "refresh_package_metadata", (), ("zypper", "--non-interactive", "refresh")),
        ("pacman", "upgrade_all_packages", (), ("pacman", "--noconfirm", "-Syu")),
        ("apk", "clean_package_cache", (), ("apk", "cache", "clean")),
        ("apk", "refresh_package_metadata", (), ("apk", "update")),
    ],
)
def test_linux_adapters_build_fixed_argv(manager: str, operation: str, packages: tuple[str, ...], expected: tuple[str, ...]) -> None:
    assert PackageManagerAdapter(manager).argv_for(operation, packages) == expected


def test_winget_and_brew_keep_package_identifiers_as_argv() -> None:
    assert PackageManagerAdapter("winget").argv_for("install_packages", ("Microsoft.VisualStudioCode",))[:5] == (
        "winget", "install", "--id", "Microsoft.VisualStudioCode", "--exact",
    )
    assert PackageManagerAdapter("brew").argv_for("install_packages", ("visual-studio-code",), package_kind="cask") == (
        "brew", "install", "--cask", "visual-studio-code",
    )


@pytest.mark.parametrize("bad", (";id", "../../etc/passwd", "pkg name", "", "$(whoami)"))
def test_package_identifier_rejects_command_injection(bad: str) -> None:
    with pytest.raises(MaintenanceExecutionError, match="软件包标识"):
        PackageManagerAdapter("apt-get").argv_for("install_packages", (bad,))


def test_pacman_rejects_database_only_refresh_operation() -> None:
    with pytest.raises(MaintenanceExecutionError, match="不支持"):
        PackageManagerAdapter("pacman").argv_for("release_upgrade")
    with pytest.raises(MaintenanceExecutionError, match="不支持"):
        PackageManagerAdapter("pacman").argv_for("refresh_package_metadata")


@pytest.mark.parametrize("manager", ("apt-get", "dnf", "dnf5", "yum", "zypper", "apk"))
def test_linux_source_refresh_capability_is_advertised_only_for_safe_adapters(manager: str) -> None:
    assert "refresh_package_metadata" in _capabilities_for_manager(manager, privileged=True)
    assert "refresh_package_metadata" not in _capabilities_for_manager("pacman", privileged=True)


@pytest.mark.parametrize("manager", ("apt-get", "zypper", "pacman", "apk", "brew", "winget"))
def test_exit_code_100_is_not_a_generic_package_manager_success(manager: str) -> None:
    profile = SystemProfile("linux", "test", "", "", "x86_64", package_manager=manager)
    assert _success_exit_codes(profile, "refresh_package_metadata") == frozenset({0})


@pytest.mark.parametrize("manager", ("dnf", "dnf5", "yum"))
def test_dnf_check_update_allows_documented_update_available_exit_code(manager: str) -> None:
    profile = SystemProfile("linux", "test", "", "", "x86_64", package_manager=manager)
    assert _success_exit_codes(profile, "check_system_updates") == frozenset({0, 100})


def test_apt_execution_environment_is_minimal_noninteractive_and_other_adapters_do_not_receive_it(monkeypatch) -> None:
    apt = SystemProfile("linux", "Ubuntu", "", "", "x86_64", package_manager="apt-get")
    dnf = SystemProfile("linux", "Fedora", "", "", "x86_64", package_manager="dnf")
    monkeypatch.setenv("APT_CONFIG", "/tmp/attacker-config")
    monkeypatch.setenv("DPKG_OPTIONS", "--force-unsafe-io")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/attacker.so")
    environment = _execution_environment(apt)
    assert environment == {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/", "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive",
    }
    assert _execution_environment(dnf) is None


@pytest.mark.asyncio
async def test_executor_rejects_apt_exit_100_but_allows_documented_dnf_check_update_exit_100() -> None:
    class EmptyStream:
        async def read(self, _size: int) -> bytes:
            return b""

    class CompletedProcess:
        returncode = 100
        stdout = EmptyStream()
        stderr = EmptyStream()
        stdin = None

        async def wait(self) -> int:
            return self.returncode

    async def create_process(*_args, **_kwargs):
        return CompletedProcess()

    executor = SystemMaintenanceExecutor()
    with patch("node_agent.services.system_maintenance.service.asyncio.create_subprocess_exec", new=create_process):
        with pytest.raises(MaintenanceExecutionError, match="退出码 100"):
            await executor._run("a" * 36, ("apt-get", "update"), 30, None, success_exit_codes=frozenset({0}))
        assert await executor._run("b" * 36, ("dnf", "check-update"), 30, None, success_exit_codes=frozenset({0, 100})) == 100


@pytest.mark.parametrize(
    ("release", "manager", "expected_id"),
    [
        ("ID=ubuntu\nID_LIKE=debian\nNAME=Ubuntu\n", "apt-get", "ubuntu"),
        ("ID=rocky\nID_LIKE='rhel fedora'\nNAME=Rocky\n", "dnf", "rocky"),
        ("ID=opensuse-tumbleweed\nID_LIKE=suse\nNAME=openSUSE\n", "zypper", "opensuse-tumbleweed"),
        ("ID=arch\nNAME=Arch\n", "pacman", "arch"),
        ("ID=alpine\nNAME=Alpine\n", "apk", "alpine"),
    ],
)
def test_linux_profile_combines_os_release_and_executable_detection(tmp_path: Path, release: str, manager: str, expected_id: str) -> None:
    path = tmp_path / "os-release"
    path.write_text(release, encoding="utf-8")
    with patch("node_agent.services.system_maintenance.service.platform.system", return_value="Linux"), \
         patch("node_agent.services.system_maintenance.service._read_os_release", return_value=_read_os_release((path,))), \
         patch("node_agent.services.system_maintenance.service._linux_package_manager", return_value=manager), \
         patch("node_agent.services.system_maintenance.service._identity", return_value=("0", True, True)):
        profile = detect_system_profile()
    assert profile.linux_id == expected_id
    assert profile.package_manager == manager
    assert profile.support_state == "supported"


def test_linux_manager_requires_os_release_family_and_executable_match() -> None:
    with patch("node_agent.services.system_maintenance.service.shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in {"apt-get", "dnf"} else None):
        assert _linux_package_manager("ubuntu", ("debian",)) == "apt-get"
        assert _linux_package_manager("rocky", ("rhel",)) == "dnf"
        assert _linux_package_manager("unknown", ()) == ""


def test_winget_rejects_multiple_packages_instead_of_silently_ignoring_them() -> None:
    with pytest.raises(MaintenanceExecutionError, match="一次只能处理一个"):
        PackageManagerAdapter("winget").argv_for("install_packages", ("Microsoft.VisualStudioCode", "Microsoft.PowerToys"))


def test_node_output_redacts_private_repository_credentials_before_progress() -> None:
    result = _redact_output("https://admin:super-secret@example.test/repo?token=abc Authorization: Bearer abc")
    assert "admin:super-secret" not in result
    assert "token=abc" not in result
    assert "Bearer abc" not in result


def test_windows_update_script_filters_only_selected_kb_updates() -> None:
    script = Path(__file__).parents[2] / "node_agent" / "services" / "system_maintenance" / "windows_update.ps1"
    source = script.read_text(encoding="utf-8")
    assert "update_ids" in source
    assert "WINDOWS_UPDATE_NOT_FOUND" in source
    assert "$installable" in source
    assert "('KB' + [string]$_)" in source
    assert "selected_kb" not in source


def test_windows_profile_reports_service_and_wsus_policy_before_advertising_update_actions() -> None:
    with patch("node_agent.services.system_maintenance.service.platform.system", return_value="Windows"), \
         patch("node_agent.services.system_maintenance.service.platform.win32_ver", return_value=("Windows", "11", "", "")), \
         patch("node_agent.services.system_maintenance.service._windows_identity", return_value=("Windows Server 2025", "26100")), \
         patch("node_agent.services.system_maintenance.service._identity", return_value=("SYSTEM", True, False)), \
         patch("node_agent.services.system_maintenance.service._windows_update_status", return_value=(True, "available", "wsus_managed", True)), \
         patch("node_agent.services.system_maintenance.service.shutil.which", side_effect=lambda name: "C:/tools/winget.exe" if name == "winget" else None):
        profile = detect_system_profile()
    assert profile.system_role == "server"
    assert profile.windows_update_api_supported is True
    assert profile.windows_update_service_state == "available"
    assert profile.windows_update_policy_state == "wsus_managed"
    assert profile.windows_update_wsus_managed is True
    assert "check_system_updates" in profile.capabilities


def test_windows_update_preflight_blocks_restricted_policy_with_readable_code() -> None:
    profile = SystemProfile(
        os_family="windows", product_name="Windows 11", version="11", build_version="26100", architecture="x86_64",
        elevated=True, support_state="supported", capabilities=("check_system_updates",),
        windows_update_api_supported=True, windows_update_service_state="available", windows_update_policy_state="restricted",
    )
    with patch.object(SystemMaintenanceExecutor, "_package_manager_busy", return_value=False), \
         patch("node_agent.services.system_maintenance.service.psutil.disk_usage") as disk_usage:
        disk_usage.return_value.free = 10 * 1024 * 1024 * 1024
        result = SystemMaintenanceExecutor().preflight(profile, "check_system_updates")
    assert result["ok"] is False
    assert any(item["code"] == "WINDOWS_UPDATE_POLICY_RESTRICTED" for item in result["blockers"])


@pytest.mark.parametrize(
    ("values", "expected_policy"),
    [
        ({(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "DisableWindowsUpdateAccess"): 1}, "restricted"),
        ({(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate"): 1}, "restricted"),
        ({(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "WUServer"): "https://wsus.example.test"}, "wsus_managed"),
    ],
)
def test_windows_update_policy_reads_each_registry_value_independently(values: dict[tuple[str, str], object], expected_policy: str) -> None:
    service_path = r"SYSTEM\CurrentControlSet\Services\wuauserv"
    values[(service_path, "Start")] = 3

    def open_key(_hive, path):
        return path

    def query_value(path, name):
        key = (path, name)
        if key not in values:
            raise OSError("missing value")
        return values[key], 0

    fake_winreg = SimpleNamespace(HKEY_LOCAL_MACHINE=object(), OpenKey=open_key, QueryValueEx=query_value)
    with patch.dict(sys.modules, {"winreg": fake_winreg}), \
         patch("node_agent.services.system_maintenance.service._first_command", return_value="powershell.exe"):
        api_supported, service_state, policy_state, wsus_managed = _windows_update_status()
    assert api_supported is True
    assert service_state == "available"
    assert policy_state == expected_policy
    assert wsus_managed is (expected_policy == "wsus_managed")


def test_winget_json_search_parser_returns_strict_package_candidates() -> None:
    result = _parse_package_search_output('{"Data":[{"PackageIdentifier":"Microsoft.PowerToys","PackageName":"PowerToys","Version":"0.91.0"}]}', "formula")
    assert result == [{"id": "Microsoft.PowerToys", "name": "PowerToys", "version": "0.91.0", "kind": "formula"}]


def test_apt_and_zypper_listing_parsers_do_not_treat_status_tokens_as_packages() -> None:
    apt = _parse_package_listing_output("Inst curl [7.0] (8.0 repo)\n", manager="apt-get", operation="check_system_updates")
    zypper = _parse_package_listing_output("v | curl | package | 8.0 | x86_64\n", manager="zypper", operation="list_installed_packages")
    assert apt["updates"][0]["id"] == "curl"
    assert zypper["packages"][0]["id"] == "curl"


@pytest.mark.parametrize("manager", ("dnf", "dnf5", "yum", "pacman"))
def test_package_info_parser_uses_name_field(manager: str) -> None:
    result = _parse_package_listing_output("Name : curl\nVersion : 8.0\n", manager=manager, operation="get_package_info")
    assert result["packages"][0]["id"] == "curl"


def test_zypper_update_parser_uses_third_column_name() -> None:
    result = _parse_package_listing_output("S | Repository | Name | Current Version | Available Version | Arch\nv | Main | curl | 8.0 | 8.1 | x86_64\n", manager="zypper", operation="check_system_updates")
    assert result["updates"][0]["id"] == "curl"


def test_homebrew_outdated_json_is_a_separate_package_update_result() -> None:
    raw = '{"formulae":[{"name":"curl","installed_versions":["8.0"],"current_version":"8.1"}],"casks":[]}'
    result = _parse_package_listing_output(raw, manager="brew", operation="check_package_updates")
    assert result["updates"][0]["id"] == "curl"
    assert result["updates"][0]["categories"] == ["homebrew", "formula"]
    assert PackageManagerAdapter("brew").argv_for("check_package_updates", package_kind="cask") == ("brew", "outdated", "--json=v2", "--cask")


def test_macos_softwareupdate_text_parser_extracts_updates_and_reboot() -> None:
    result = _parse_softwareupdate_output("""
* Label: macOS 15.5-24F74
    Title: macOS Sequoia 15.5
    Version: 15.5
    Size: 1.2GB
    Action: restart
""")
    assert result["reboot_required"] is True
    assert result["updates"][0]["title"] == "macOS Sequoia 15.5"
    assert result["updates"][0]["size_bytes"] == int(1.2 * 1024**3)


@pytest.mark.asyncio
async def test_windows_update_rejects_non_kb_selected_update_id() -> None:
    profile = SystemProfile("windows", "Windows 11", "", "", "x86_64", elevated=True, capabilities=("install_system_updates",))
    with pytest.raises(MaintenanceExecutionError, match="KB"):
        await SystemMaintenanceExecutor().execute("b4fa4c27-7b07-4e49-a6f1-bd2f21d55d72", profile, "install_system_updates", update_ids=("not-a-kb",))


def test_cancel_tombstone_rejects_late_system_maintenance_start() -> None:
    from node_agent.gen.tenon_proto.tenon.node.v1 import system_operation_pb2
    from node_agent.protocol.signing import generate_grpc_signature
    from node_agent.rpc.bootstrap import build_grpclib_mapping
    from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
    from node_agent.rpc.handlers import system_operations as sysop_handlers

    outbound = GrpcOutboundBridge(lambda: "node-1")
    token = "maint-token"
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"system_maintenance": True}},
        token_getter=lambda: token,
        outbound=outbound,
    )
    mapping = build_grpclib_mapping(lambda: ctx)
    request_id = "b4fa4c27-7b07-4e49-a6f1-bd2f21d55d72"
    sysop_handlers._CANCELLED_REQUESTS = OrderedDict()

    class _Stream:
        def __init__(self, msg, method):
            self._msg = msg
            self.metadata = generate_grpc_signature(token, method, msg.SerializeToString(deterministic=True))
            self.peer = None
            self.deadline = None
            self.user_agent = None
            self.responses = []

        async def recv_message(self):
            return self._msg

        async def send_message(self, message, *, end=False):
            self.responses.append(message)

    with patch("node_agent.rpc.handlers.system_operations.load_maintenance_cancel_tombstones", return_value=OrderedDict()), patch(
        "node_agent.rpc.handlers.system_operations.save_maintenance_cancel_tombstones"
    ):
        cancel_req = system_operation_pb2.CancelMaintenanceRequest(request_id=request_id)
        asyncio.run(mapping["/tenon.node.v1.SystemOperationService/CancelMaintenance"].func(
            _Stream(cancel_req, "/tenon.node.v1.SystemOperationService/CancelMaintenance")
        ))
        exec_req = system_operation_pb2.ExecuteMaintenanceRequest(
            request_id=request_id, operation="check_system_updates", package_kind="formula", timeout_seconds=60
        )
        exec_stream = _Stream(exec_req, "/tenon.node.v1.SystemOperationService/ExecuteMaintenance")
        asyncio.run(mapping["/tenon.node.v1.SystemOperationService/ExecuteMaintenance"].func(exec_stream))
    events = []
    while not outbound.queue.empty():
        events.append(outbound.queue.get_nowait())
    assert events[-1].system_maintenance_result.status == "cancelled"


def test_cancel_after_acceptance_prevents_executor_start() -> None:
    from node_agent.gen.tenon_proto.tenon.node.v1 import system_operation_pb2
    from node_agent.protocol.parsers import parse_system_maintenance
    from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
    from node_agent.rpc.handlers import system_operations as sysop_handlers

    request_id = "0b9c758f-ec4e-43ba-af6b-a9fe8f2cb924"
    sysop_handlers._CANCELLED_REQUESTS = OrderedDict()
    outbound = GrpcOutboundBridge(lambda: "node-1")
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"system_maintenance": True}},
        token_getter=lambda: "tok",
        outbound=outbound,
    )
    profile = SystemProfile("linux", "Ubuntu", "24.04", "", "x86_64", package_manager="apt-get", elevated=True, capabilities=("check_system_updates",))
    parsed = parse_system_maintenance({
        "request_id": request_id, "operation": "check_system_updates",
        "packages": [], "query": "", "package_kind": "formula", "timeout_seconds": 60,
    })
    with patch.object(sysop_handlers._SHARED_MAINTENANCE_EXECUTOR, "execute", new=AsyncMock(return_value=0)) as mocked_exec:
        async def scenario() -> None:
            task = asyncio.create_task(sysop_handlers._execute_maintenance_bg(ctx, parsed, profile))
            sysop_handlers._cancelled_map()[request_id] = 4_102_444_800.0
            await task

        asyncio.run(scenario())
        mocked_exec.assert_not_awaited()


def test_cancel_tombstones_persist_and_drop_expired_entries(tmp_path: Path) -> None:
    from node_agent.rpc.handlers import system_operations as sysop_handlers

    path = tmp_path / "cancellations.json"
    entries = OrderedDict((("b4fa4c27-7b07-4e49-a6f1-bd2f21d55d72", 4_102_444_800.0),))
    with patch.object(sysop_handlers, "_maintenance_cancel_tombstone_file", return_value=path):
        sysop_handlers.save_maintenance_cancel_tombstones(entries)
        assert sysop_handlers.load_maintenance_cancel_tombstones() == entries
        path.write_text('[{"request_id":"b4fa4c27-7b07-4e49-a6f1-bd2f21d55d72","expires_at":0}]', encoding="utf-8")
        assert sysop_handlers.load_maintenance_cancel_tombstones() == OrderedDict()


def test_autoremove_is_never_constructed_with_shell_substitution() -> None:
    with pytest.raises(MaintenanceExecutionError):
        PackageManagerAdapter("pacman").argv_for("autoremove_packages")


def test_mutating_preflight_requires_actual_elevation_not_sudo_presence() -> None:
    profile = SystemProfile(
        os_family="linux", product_name="Ubuntu", version="24.04", build_version="", architecture="x86_64",
        package_manager="apt-get", elevated=False, supports_sudo=True, support_state="supported",
        capabilities=("install_packages",),
    )
    with patch.object(SystemMaintenanceExecutor, "_package_manager_busy", return_value=False), \
         patch.object(SystemMaintenanceExecutor, "_dpkg_incomplete", return_value=False), \
         patch("node_agent.services.system_maintenance.service.psutil.disk_usage") as disk_usage:
        disk_usage.return_value.free = 10 * 1024 * 1024 * 1024
        result = SystemMaintenanceExecutor().preflight(profile, "install_packages")
    assert result["ok"] is False
    assert any(item["code"] == "INSUFFICIENT_PRIVILEGE" for item in result["blockers"])


def test_homebrew_refresh_checks_busy_state_but_does_not_require_root() -> None:
    profile = SystemProfile(
        os_family="macos", product_name="macOS", version="15", build_version="", architecture="arm64",
        package_manager="brew", elevated=False, supports_sudo=False, support_state="supported",
        capabilities=("refresh_package_metadata",),
    )
    executor = SystemMaintenanceExecutor()
    with patch.object(SystemMaintenanceExecutor, "_package_manager_busy", return_value=True), \
         patch("node_agent.services.system_maintenance.service.psutil.disk_usage") as disk_usage:
        disk_usage.return_value.free = 10 * 1024 * 1024 * 1024
        busy = executor.preflight(profile, "refresh_package_metadata")
    assert busy["requires_privilege"] is False
    assert any(item["code"] == "PACKAGE_MANAGER_BUSY" for item in busy["blockers"])
    assert not any(item["code"] == "INSUFFICIENT_PRIVILEGE" for item in busy["blockers"])


def test_repository_probe_classifies_dns_and_connectivity_failures() -> None:
    with patch("node_agent.services.system_maintenance.service.socket.getaddrinfo", side_effect=socket.gaierror()), \
         patch("node_agent.services.system_maintenance.service.socket.create_connection") as connect:
        dns = _probe_repositories(("repo.example.test:443",))
    assert dns[0]["code"] == "DNS_FAILURE"
    connect.assert_not_called()
    with patch("node_agent.services.system_maintenance.service.socket.getaddrinfo", return_value=[]), \
         patch("node_agent.services.system_maintenance.service.socket.create_connection", side_effect=OSError("offline")):
        unavailable = _probe_repositories(("offline.example.test:443",))
    assert unavailable[0]["code"] == "REPOSITORY_UNAVAILABLE"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("deb https://archive.ubuntu.com/ubuntu noble main", "archive.ubuntu.com:443"),
        ("URIs: https://deb.debian.org/debian", "deb.debian.org:443"),
        ("baseurl=http://mirror.example.test/rpm", "mirror.example.test:80"),
        ("metalink=https://mirrors.fedoraproject.org/metalink", "mirrors.fedoraproject.org:443"),
        ("mirrorlist=http://mirrorlist.centos.org/?release=9", "mirrorlist.centos.org:80"),
        ("Server = https://mirror.archlinux.org/$repo/os/$arch", "mirror.archlinux.org:443"),
        ("https://dl-cdn.alpinelinux.org/alpine/v3.20/main", "dl-cdn.alpinelinux.org:443"),
    ],
)
def test_repository_endpoint_parser_supports_native_source_formats(line: str, expected: str) -> None:
    assert _repository_endpoint_from_line(line) == expected


@pytest.mark.parametrize("line", ("", "# disabled", "file:///local/repo", "URIs: not-a-url", "https://:443/broken"))
def test_repository_endpoint_parser_refuses_non_network_or_invalid_sources(line: str) -> None:
    assert _repository_endpoint_from_line(line) is None


def test_repository_configuration_marks_large_file_as_unverifiable_without_reading_it_all(tmp_path: Path) -> None:
    source = tmp_path / "sources.list"
    source.write_bytes(b"deb https://repo.example.test/stable main\n" + b"# padding\n" * 20_000)
    with patch("node_agent.services.system_maintenance.service._repository_config_paths", return_value=(source,)):
        endpoints, verified = _repository_configuration("apt-get")
    assert endpoints == ("repo.example.test:443",)
    assert verified is False


def test_repository_configuration_marks_excessive_config_file_count_as_unverifiable(tmp_path: Path) -> None:
    paths: list[Path] = []
    for index in range(33):
        source = tmp_path / f"{index}.repo"
        source.write_text(f"baseurl=https://repo{index}.example.test/rpm\n", encoding="utf-8")
        paths.append(source)
    with patch("node_agent.services.system_maintenance.service._repository_config_paths", return_value=iter(paths)):
        endpoints, verified = _repository_configuration("dnf")
    assert len(endpoints) == 3
    assert verified is False


def test_repository_configuration_continues_validation_after_three_endpoints(tmp_path: Path) -> None:
    valid = tmp_path / "valid.sources"
    valid.write_text(
        "URIs: https://one.example.test/repo\nURIs: https://two.example.test/repo\nURIs: https://three.example.test/repo\n",
        encoding="utf-8",
    )
    oversized = tmp_path / "oversized.sources"
    oversized.write_bytes(b"URIs: https://four.example.test/repo\n" + b"# padding\n" * 20_000)
    with patch("node_agent.services.system_maintenance.service._repository_config_paths", return_value=(valid, oversized)):
        endpoints, verified = _repository_configuration("apt-get")
    assert endpoints == ("one.example.test:443", "two.example.test:443", "three.example.test:443")
    assert verified is False


def test_repository_probe_uses_short_ttl_cache_to_avoid_repeated_dns_work() -> None:
    from node_agent.services.system_maintenance import service

    with service._repository_probe_cache_lock:
        service._repository_probe_cache.clear()
    with patch("node_agent.services.system_maintenance.service.socket.getaddrinfo", return_value=[] ) as lookup, \
         patch("node_agent.services.system_maintenance.service.socket.create_connection") as connect:
        connect.return_value.__enter__.return_value = None
        assert _probe_repositories(("repo.example.test:443",)) == []
        assert _probe_repositories(("repo.example.test:443",)) == []
    assert lookup.call_count == 1
    assert connect.call_count == 1


@pytest.mark.asyncio
async def test_bounded_blocking_rejects_work_when_all_slots_are_occupied() -> None:
    from types import MappingProxyType
    from grpclib.const import Status
    from grpclib.exceptions import GRPCError
    from node_agent.rpc.context import BoundedExecutorManager

    mgr = BoundedExecutorManager(MappingProxyType({"package_cache": (1, 0.05)}))
    sem = await mgr.acquire_slot("package_cache")
    try:
        with pytest.raises(GRPCError) as exc_info:
            await mgr.acquire_slot("package_cache")
        assert exc_info.value.status == Status.RESOURCE_EXHAUSTED
    finally:
        sem.release()
        mgr.shutdown(wait=False)


@pytest.mark.asyncio
async def test_bounded_blocking_timeout_does_not_consume_default_asyncio_executor() -> None:
    from types import MappingProxyType
    from node_agent.rpc.context import BoundedExecutorManager

    release = threading.Event()
    mgr = BoundedExecutorManager(MappingProxyType({"package_cache": (1, 0.1)}))
    try:
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(
                mgr.run_blocking("package_cache", lambda: release.wait(1)),
                timeout=0.02,
            )
    finally:
        release.set()
        mgr.shutdown(wait=False)


@pytest.mark.asyncio
async def test_package_cache_snapshot_timeout_rejects_follow_up_scan_without_queueing() -> None:
    from types import MappingProxyType
    from grpclib.const import Status
    from grpclib.exceptions import GRPCError
    from node_agent.rpc.context import BoundedExecutorManager

    release = threading.Event()
    mgr = BoundedExecutorManager(MappingProxyType({"package_cache": (1, 0.02)}))
    sem = await mgr.acquire_slot("package_cache")
    fut = asyncio.create_task(mgr.run_blocking("package_cache", lambda: release.wait(1)))
    try:
        with pytest.raises(GRPCError) as exc_info:
            await mgr.acquire_slot("package_cache")
        assert exc_info.value.status == Status.RESOURCE_EXHAUSTED
    finally:
        release.set()
        await fut
        sem.release()
        mgr.shutdown(wait=False)
