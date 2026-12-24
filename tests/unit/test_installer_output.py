import asyncio
import base64
import sys

from node_agent.plugins.installer_output import stream_installer


def test_real_installer_output_flushes_across_quiet_period():
    async def scenario():
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-u", "-c",
            "import time; print('first',flush=True); time.sleep(0.6); print('second',flush=True)",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        events = []

        async def send(message):
            events.append(message)

        async def terminate(process):
            if process.returncode is None:
                process.terminate()
            await process.wait()

        result = await stream_installer(child, installer="pip", action="output", context={},
            send=send, secret_values=(), wheel_names=(), timeout_seconds=5, terminate=terminate)
        assert result["exit_code"] == 0 and not result["timed_out"]
        assert len(events) >= 2
        assert b"first" in base64.b64decode(events[0]["data"]["bytes_b64"])
        assert b"second" in base64.b64decode(events[-1]["data"]["bytes_b64"])

    asyncio.run(scenario())


def test_real_installer_deadline_terminates_only_child():
    async def scenario():
        child = await asyncio.create_subprocess_exec(sys.executable, "-u", "-c", "import time; time.sleep(20)",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)

        async def send(_):
            pass

        async def terminate(process):
            if process.returncode is None:
                process.terminate()
            await process.wait()

        result = await stream_installer(child, installer="pip", action="output", context={},
            send=send, secret_values=(), wheel_names=(), timeout_seconds=0.2, terminate=terminate)
        assert result["timed_out"] and child.returncode is not None

    asyncio.run(scenario())
