import asyncio
import contextlib
import json

import pytest

from node_agent.plugins.power_runtime import SystemPowerController


def controller(path, executed, config=None):
    return SystemPowerController(plugin_id="power-sample", host_state_dir=path, config_getter=lambda: config if config is not None else {}, power_executor=lambda operation: executed.append(operation))


def test_restart_cancels_orphaned_timer_and_keeps_replay_terminal(tmp_path):
    executed = []

    async def scenario():
        first = controller(tmp_path, executed)
        await first.shutdown(idempotency_key="timer-one", delay_seconds=3600)
        task = first._timer_task
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        restarted = controller(tmp_path, executed)
        state = restarted.get_status()
        assert state["active"]["status"] == "cancelled"
        assert state["active"]["error"] == "runtime_restarted"
        assert state["has_pending_timer"] is False
        replay = await restarted.shutdown(idempotency_key="timer-one", delay_seconds=0)
        assert replay["deduplicated"] is True
        assert replay["status"] == "cancelled"
        assert executed == []
        await first.close()
        await restarted.close()

    asyncio.run(scenario())


def test_runtime_close_persists_timer_cancellation(tmp_path):
    executed = []

    async def scenario():
        port = controller(tmp_path, executed)
        await port.shutdown(idempotency_key="timer-close", delay_seconds=3600)
        await port.close()
        state = port.get_status()
        assert state["active"]["status"] == "cancelled"
        assert state["active"]["error"] == "runtime_closed"
        assert state["has_pending_timer"] is False
        await port.close()
        replay = await port.shutdown(idempotency_key="timer-close", delay_seconds=0)
        assert replay["status"] == "cancelled"
        assert executed == []

    asyncio.run(scenario())


@pytest.mark.parametrize("policy_failure", [False, True])
def test_delayed_shutdown_rechecks_disabled_or_unavailable_policy(tmp_path, monkeypatch, policy_failure):
    executed = []
    config = {}
    original_sleep = asyncio.sleep

    async def scenario():
        gate = asyncio.Event()

        async def wait(_seconds):
            await gate.wait()

        monkeypatch.setattr(asyncio, "sleep", wait)
        port = controller(tmp_path, executed, config)
        await port.shutdown(idempotency_key="timer-policy", delay_seconds=60)
        task = port._timer_task
        await original_sleep(0)
        if policy_failure:
            def unavailable():
                raise RuntimeError("configuration unavailable")
            port._config_getter = unavailable
        else:
            config["plugin_runtime"] = {"allow_system_power": False}
        gate.set()
        await task
        assert port.get_status()["active"]["status"] == "cancelled"
        assert port.get_status()["active"]["error"] == "power_policy_denied"
        assert executed == []
        await port.close()

    asyncio.run(scenario())


def test_restart_marks_interrupted_execution_unconfirmed_without_retry(tmp_path):
    record = {"idempotency_key": "interrupted", "status": "executing", "owner_plugin_id": "power-sample"}
    (tmp_path / "system_power.json").write_text(json.dumps({"active": record, "history": {"interrupted": record}}))
    executed = []
    port = controller(tmp_path, executed)
    assert port.get_status()["active"]["status"] == "failed"
    assert asyncio.run(port.shutdown(idempotency_key="interrupted"))["deduplicated"] is True
    assert executed == []


def test_cancellation_before_shutdown_is_persisted_without_touching_other_timer(tmp_path):
    executed = []

    async def scenario():
        port = controller(tmp_path, executed)
        assert (await port.cancel_shutdown())["status"] == "idle"
        assert port.get_status()["history_count"] == 0
        await port.shutdown(idempotency_key="other-active", delay_seconds=3600)
        cancelled = await port.cancel_shutdown(idempotency_key="cancel-first")
        assert cancelled["status"] == "cancelled"
        assert port.get_status()["active"]["idempotency_key"] == "other-active"
        assert port.get_status()["has_pending_timer"] is True
        replay = await port.shutdown(idempotency_key="cancel-first", delay_seconds=0)
        assert replay["status"] == "cancelled"
        assert replay["deduplicated"] is True
        assert (await port.cancel_shutdown(idempotency_key="cancel-first"))["already_cancelled"] is True
        await port.close()
        restarted = controller(tmp_path, executed)
        assert (await restarted.shutdown(idempotency_key="cancel-first"))["status"] == "cancelled"
        assert executed == []

    asyncio.run(scenario())
