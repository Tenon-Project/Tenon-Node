"""容器资源采样的计算口径与批量采集边界。

覆盖 Docker Desktop 顶部资源条依赖的三件事：CPU 百分比按 Docker CLI 口径
计算、内存用量扣除 page cache、批量采样在有界并发下只采运行中容器。
"""
from __future__ import annotations

import pytest

from node_agent.services.docker import DockerService


class FakeContainer:
    """最小容器替身：只提供批量采样路径实际读取的属性。"""

    def __init__(self, name: str, status: str = "running", stats: dict | None = None, error: Exception | None = None):
        self.name = name
        self.id = f"{name}-id"
        self.short_id = name[:12]
        self.status = status
        self._stats = stats or {}
        self._error = error
        self.stats_calls = 0

    def stats(self, stream: bool = False):
        assert stream is False, "批量采样必须是非流式"
        self.stats_calls += 1
        if self._error is not None:
            raise self._error
        return self._stats


class FakeContainersApi:
    def __init__(self, containers: list[FakeContainer]):
        self._containers = containers
        self.list_calls: list[dict] = []

    def list(self, **kwargs):
        self.list_calls.append(kwargs)
        return list(self._containers)


class FakeClient:
    def __init__(self, containers: list[FakeContainer]):
        self.containers = FakeContainersApi(containers)


def build_stats(*, total: int = 300, pre_total: int = 100, system: int = 5000,
                pre_system: int = 4000, online_cpus: int = 4,
                memory_usage: int = 1000, memory_limit: int = 8000,
                inactive_file: int | None = 200, rx: int = 10, tx: int = 20,
                pids: int = 12) -> dict:
    """构造一帧 docker stats 结构。"""
    memory_stats: dict = {"usage": memory_usage, "limit": memory_limit}
    if inactive_file is not None:
        memory_stats["stats"] = {"inactive_file": inactive_file}
    return {
        "cpu_stats": {
            "cpu_usage": {"total_usage": total, "percpu_usage": [1] * online_cpus},
            "system_cpu_usage": system,
            "online_cpus": online_cpus,
        },
        "precpu_stats": {
            "cpu_usage": {"total_usage": pre_total},
            "system_cpu_usage": pre_system,
        },
        "memory_stats": memory_stats,
        "networks": {"eth0": {"rx_bytes": rx, "tx_bytes": tx}},
        "pids_stats": {"current": pids},
    }


class TestContainerCpuPercent:
    def test_matches_docker_cli_formula(self):
        assert DockerService._container_cpu_percent(build_stats()) == 80.0

    def test_scales_with_available_cores(self):
        assert DockerService._container_cpu_percent(build_stats(online_cpus=8)) == 160.0

    def test_returns_none_when_system_time_is_missing(self):
        stats = build_stats()
        stats["cpu_stats"].pop("system_cpu_usage")
        assert DockerService._container_cpu_percent(stats) is None

    def test_returns_none_when_system_delta_is_zero(self):
        assert DockerService._container_cpu_percent(build_stats(system=4000, pre_system=4000)) is None

    def test_returns_none_when_cpu_usage_goes_backwards(self):
        assert DockerService._container_cpu_percent(build_stats(total=50, pre_total=100)) is None

    def test_returns_none_for_empty_stats(self):
        assert DockerService._container_cpu_percent({}) is None

    def test_falls_back_to_percpu_length_when_online_cpus_missing(self):
        stats = build_stats(online_cpus=2)
        stats["cpu_stats"].pop("online_cpus")
        assert DockerService._container_cpu_percent(stats) == 40.0


class TestContainerMemoryUsage:
    def test_subtracts_inactive_file_page_cache(self):
        result = DockerService._container_memory_usage(build_stats())
        assert result == {"usage": 800, "raw_usage": 1000, "limit": 8000}

    def test_keeps_raw_usage_when_cgroup_shape_has_no_cache(self):
        result = DockerService._container_memory_usage(build_stats(inactive_file=None))
        assert result == {"usage": 1000, "raw_usage": 1000, "limit": 8000}

    def test_reports_none_when_memory_stats_absent(self):
        assert DockerService._container_memory_usage({}) == {"usage": None, "raw_usage": None, "limit": None}

    def test_does_not_subtract_cache_beyond_usage(self):
        result = DockerService._container_memory_usage(build_stats(memory_usage=100, inactive_file=500))
        assert result["usage"] == -400


class TestContainerNetworkTotals:
    def test_sums_every_interface(self):
        stats = {"networks": {"eth0": {"rx_bytes": 10, "tx_bytes": 20}, "eth1": {"rx_bytes": 5, "tx_bytes": 7}}}
        assert DockerService._container_network_totals(stats) == {"rx_bytes": 15, "tx_bytes": 27}

    def test_ignores_malformed_interfaces(self):
        assert DockerService._container_network_totals({"networks": {"lo": "junk"}}) == {"rx_bytes": 0, "tx_bytes": 0}

    def test_returns_zero_without_networks(self):
        assert DockerService._container_network_totals({}) == {"rx_bytes": 0, "tx_bytes": 0}


class TestContainerStatsBatch:
    def test_samples_only_running_containers(self):
        client = FakeClient([
            FakeContainer("running-one", "running", build_stats()),
            FakeContainer("exited-one", "exited", build_stats()),
        ])
        result = DockerService(None)._container_stats_batch(
            client=client, payload={"all": True, "running_only": True},
        )
        assert [item["id"] for item in result["items"]] == ["running-one-id"]
        assert isinstance(result["sampled_at"], int)

    def test_running_only_keeps_paused_containers(self):
        """paused 仍占资源，面板要给它显示 CPU/内存，采样范围必须包含。"""
        client = FakeClient([
            FakeContainer("running-one", "running", build_stats()),
            FakeContainer("paused-one", "paused", build_stats()),
            FakeContainer("exited-one", "exited", build_stats()),
        ])
        result = DockerService(None)._container_stats_batch(
            client=client, payload={"all": True, "running_only": True},
        )
        assert sorted(item["id"] for item in result["items"]) == ["paused-one-id", "running-one-id"]

    def test_running_only_false_keeps_non_running_out_of_samples_anyway(self):
        client = FakeClient([FakeContainer("exited-one", "exited", build_stats())])
        result = DockerService(None)._container_stats_batch(client=client, payload={})
        assert result["items"] == []

    def test_passes_timeout_free_non_stream_call(self):
        container = FakeContainer("one", "running", build_stats())
        client = FakeClient([container])
        DockerService(None)._container_stats_batch(client=client, payload={})
        assert container.stats_calls == 1

    def test_survives_a_container_that_fails_to_sample(self):
        client = FakeClient([
            FakeContainer("broken", "running", error=RuntimeError("daemon busy")),
            FakeContainer("healthy", "running", build_stats()),
        ])
        result = DockerService(None)._container_stats_batch(client=client, payload={})
        assert [item["id"] for item in result["items"]] == ["healthy-id"]

    def test_honours_limit(self):
        containers = [FakeContainer(f"c{index}", "running", build_stats()) for index in range(5)]
        result = DockerService(None)._container_stats_batch(
            client=FakeClient(containers), payload={"limit": 2},
        )
        assert len(result["items"]) == 2

    def test_clamps_limit_to_at_least_one(self):
        containers = [FakeContainer(f"c{index}", "running", build_stats()) for index in range(3)]
        result = DockerService(None)._container_stats_batch(
            client=FakeClient(containers), payload={"limit": 0},
        )
        assert len(result["items"]) == 1

    def test_returns_empty_items_for_no_containers(self):
        result = DockerService(None)._container_stats_batch(client=FakeClient([]), payload={})
        assert result["items"] == []


class TestContainerSummaryFields:
    def test_exposes_state_fields_needed_by_the_detail_drawer(self):
        class SummaryContainer:
            id = "abc123"
            short_id = "abc123"
            name = "demo"
            status = "exited"
            labels = {"com.docker.compose.project": "stack"}
            attrs = {
                "Config": {"Image": "nginx:latest"},
                "Image": "sha256:deadbeef",
                "Created": "2026-01-01T00:00:00Z",
                "State": {
                    "StartedAt": "2026-01-01T00:00:00Z",
                    "FinishedAt": "2026-01-01T01:00:00Z",
                    "ExitCode": 1,
                },
                "RestartCount": 3,
                "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}, "Networks": {}},
            }

        summary = DockerService(None)._container_summary(SummaryContainer())
        assert summary["image_id"] == "sha256:deadbeef"
        assert summary["started_at"] == "2026-01-01T00:00:00Z"
        assert summary["finished_at"] == "2026-01-01T01:00:00Z"
        assert summary["exit_code"] == 1
        assert summary["restart_count"] == 3
        assert summary["ports"] == {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}

    def test_tolerates_missing_state_block(self):
        class BareContainer:
            id = "abc"
            short_id = "abc"
            name = "bare"
            status = "created"
            labels = {}
            attrs = {}

        summary = DockerService(None)._container_summary(BareContainer())
        assert summary["started_at"] is None
        assert summary["exit_code"] is None
        assert summary["restart_count"] is None


@pytest.mark.parametrize("operation", ["stats", "logs"])
def test_container_read_operations_need_no_manage_flag(operation):
    """stats/logs 属于读操作，不应要求 docker_container_manage 写开关。"""
    from node_agent.services.docker import _READ_OPERATIONS

    assert operation in _READ_OPERATIONS
