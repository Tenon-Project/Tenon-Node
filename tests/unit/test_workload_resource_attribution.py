"""Exact workload cgroup accounting must not fall back to host counters."""
from pathlib import Path
from types import SimpleNamespace

from node_agent.plugins import process_cgroup_resources as resources


UNIT = "sm-workload-" + "a" * 24 + "-" + "b" * 12 + ".service"
OTHER = "sm-workload-" + "c" * 24 + "-" + "d" * 12 + ".service"


def _fixture(tmp_path):
    proc = tmp_path / "proc"
    cgroup = tmp_path / "cgroup"
    (proc / "123").mkdir(parents=True)
    (proc / "124").mkdir()
    group = cgroup / "system.slice" / UNIT
    (group / "children").mkdir(parents=True)
    (proc / "123" / "cgroup").write_text(f"0::/system.slice/{UNIT}/children\n")
    (proc / "124" / "cgroup").write_text(f"0::/system.slice/{OTHER}\n")
    (group / "cpu.stat").write_text("usage_usec 3029335\nuser_usec 2900000\n")
    (group / "memory.current").write_text("17379328\n")
    (group / "memory.max").write_text("268435456\n")
    (group / "children" / "memory.max").write_text("1048576\n")
    (group / "io.stat").write_text("254:0 rbytes=4096 wbytes=16777216 rios=1 wios=16\n")
    return proc, cgroup, group


def test_exact_unit_counts_descendants_and_rejects_other_workload(tmp_path):
    proc, cgroup, group = _fixture(tmp_path)
    found = resources.read_workload_cgroup_resources(123, UNIT, proc_root=proc, cgroup_root=cgroup)
    assert found["cpu_seconds"] == 3.029335
    assert found["memory_used_bytes"] == 17379328
    assert found["memory_limit_bytes"] == 268435456
    assert found["disk_read_bytes"] == 4096
    assert found["disk_write_bytes"] == 16777216
    assert found["network_rx_bytes"] is None and found["network_tx_bytes"] is None
    assert resources.read_workload_cgroup_resources(124, UNIT, proc_root=proc, cgroup_root=cgroup) is None
    (group / "memory.current").unlink()
    (group / "memory.current").symlink_to(proc / "123" / "cgroup")
    assert resources.read_workload_cgroup_resources(123, UNIT, proc_root=proc, cgroup_root=cgroup)["memory_used_bytes"] is None


def test_network_accounting_uses_exact_managed_unit_and_rejects_sentinel(monkeypatch):
    values = {"stdout": f"ControlGroup=/system.slice/{UNIT}\nIPAccounting=yes\nIPIngressBytes=3151776\nIPEgressBytes=3150424\n"}
    def run(args, **kwargs):
        assert args[-1] == UNIT
        assert kwargs["timeout"] == 1.0
        return SimpleNamespace(**values)
    monkeypatch.setattr(resources.subprocess, "run", run)
    assert resources._unit_ip_counters(UNIT) == (3151776, 3150424)
    values["stdout"] = f"ControlGroup=/system.slice/{OTHER}\nIPAccounting=yes\nIPIngressBytes=3151776\nIPEgressBytes=3150424\n"
    assert resources._unit_ip_counters(UNIT) == (None, None)
    values["stdout"] = f"ControlGroup=/system.slice/{UNIT}\nIPAccounting=yes\nIPIngressBytes=18446744073709551615\nIPEgressBytes=[not set]\n"
    assert resources._unit_ip_counters(UNIT) == (None, None)


def test_absent_or_malformed_io_is_never_reported_as_zero():
    assert resources._io_counters("") == (None, None)
    assert resources._io_counters("254:0 rbytes=0 wbytes=0") == (0, 0)
    assert resources._io_counters("254:0 rbytes=-1 wbytes=0") == (None, None)
