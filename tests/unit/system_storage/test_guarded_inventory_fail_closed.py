import asyncio
import os
import time
from types import SimpleNamespace
import pytest

from node_agent.rpc.handlers.storage import build_context_storage_actions, _active_workload_ids
from node_agent.services.system_storage.contracts import StorageError

class Good:
    def active_storage_workload_ids(self):
        return ("still-active",)

class Broken:
    def active_storage_workload_ids(self):
        raise RuntimeError("private-canary-/host/state")

def test_registered_runtime_inventory_failure_blocks_gc_and_root_switch(tmp_path, monkeypatch):
    old=tmp_path/"old";old.mkdir()
    victim=old/"owner"/"workload"/"expires";victim.mkdir(parents=True)
    (victim/"keep").write_bytes(b"must survive")
    past=time.time()-10*86400
    os.utime(victim,(past,past))
    target=tmp_path/"new"
    settings={"plugin_runtime":{"data_root":str(old),"workload_ttl_hours":1,
                               "storage_drain_timeout_seconds":2,"min_free_percent":0},
              "safe":{"storage_config":True}}
    ctx=SimpleNamespace(config_getter=lambda:settings)
    actions=build_context_storage_actions(ctx)
    good=Good();broken=Broken()
    actions.register_runtime(good);actions.register_runtime(broken)
    # Real actions use the same fail-closed inventory callback before any
    # GC delete or data-root copy. Assert the positive control too.
    with pytest.raises(StorageError) as err:
        asyncio.run(actions.reclaim({}))
    assert err.value.code=="STORAGE_ACTIVITY_UNAVAILABLE"
    assert "private-canary" not in str(err.value) and (victim/"keep").read_bytes()==b"must survive"
    result=asyncio.run(actions.set_data_root({"request_id":"isolated-test", "data_root":str(target),"migrate_existing":True}))
    assert result["ok"] is False and result["error_code"]=="STORAGE_ACTIVITY_UNAVAILABLE"
    assert "private-canary" not in result["message"]
    assert not target.exists() and (victim/"keep").read_bytes()==b"must survive"
    actions.unregister_runtime(broken)
    assert "still-active" in _active_workload_ids(ctx,actions)

def test_missing_root_does_not_hide_registered_workload(tmp_path):
    missing=tmp_path/"not-mounted"
    ctx=SimpleNamespace(config_getter=lambda:{"plugin_runtime":{"data_root":str(missing)}})
    actions=build_context_storage_actions(ctx)
    assert _active_workload_ids(ctx,actions)==()
    actions.register_runtime(Good())
    assert _active_workload_ids(ctx,actions)==("still-active",)
    actions.register_runtime(Broken())
    with pytest.raises(StorageError,match="活动负载清单不可用"):
        _active_workload_ids(ctx,actions)
