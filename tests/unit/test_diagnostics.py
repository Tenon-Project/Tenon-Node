from pathlib import Path

import pytest

from node_agent.services.diagnostics import DiagnosticCollectionRequest, _read_fixed_text, _snapshot, collect


def test_diagnostic_collect_rejects_unknown_template_before_writing_files(tmp_path, monkeypatch):
    monkeypatch.setattr("node_agent.services.diagnostics.data_root", lambda: tmp_path)
    with pytest.raises(ValueError):
        collect(DiagnosticCollectionRequest("5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "shell"))
    assert not (tmp_path / "diagnostics").exists()


def test_diagnostic_collect_writes_only_bounded_archive_under_data_root(tmp_path, monkeypatch):
    monkeypatch.setattr("node_agent.services.diagnostics.data_root", lambda: tmp_path)
    path, size = collect(DiagnosticCollectionRequest("5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "network"))
    archive = Path(path)
    assert archive.parent == tmp_path / "diagnostics"
    assert archive.suffixes == [".tar", ".gz"]
    assert size == archive.stat().st_size
    assert size > 0


def test_diagnostic_fixed_file_reader_rejects_symbolic_links(tmp_path):
    target = tmp_path / "secret"
    link = tmp_path / "resolver"
    target.write_text("token=not-for-diagnostics", encoding="utf-8")
    link.symlink_to(target)
    assert _read_fixed_text(str(link)) == ""


def test_time_diagnostic_uses_fixed_structured_fields(monkeypatch):
    monkeypatch.setattr("node_agent.services.diagnostics._read_fixed_text", lambda *_args: "tsc")
    snapshot = _snapshot("time")
    assert snapshot["template"] == "time"
    assert snapshot["time_sync"]["clock_source"] == "tsc"


def test_gpu_template_reports_rknpu_driver_without_nvidia(monkeypatch):
    """GPU 诊断模板必须同时覆盖瑞芯微 NPU 驱动，非 NVIDIA 平台才能定位问题。"""
    monkeypatch.setattr(
        "node_agent.services.diagnostics._read_fixed_text",
        lambda path, maximum=8192: {"version": "0.8.8"}.get(path.rsplit("/", 1)[-1], ""),
    )
    snapshot = _snapshot("gpu")
    assert snapshot["gpu"]["rknpu_driver"] == "0.8.8"
    assert "nvidia_driver" in snapshot["gpu"]


def test_gpu_template_keeps_both_vendor_slots_on_absent_files(monkeypatch):
    """两套驱动都不存在时字段仍在，值为空串，便于上层区分「未安装」与「未采集」。"""
    monkeypatch.setattr("node_agent.services.diagnostics._read_fixed_text", lambda *_args, **_kwargs: "")
    snapshot = _snapshot("gpu")
    assert snapshot["gpu"] == {"nvidia_driver": "", "rknpu_driver": ""}
