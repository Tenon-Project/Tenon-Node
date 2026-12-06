from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from utils.shellTaskUtils import shellTaskUtils


class FakeScheduler:
    def __init__(self, running=False):
        self.running = running
        self.start_count = 0

    def start(self):
        self.start_count += 1
        self.running = True


def _new_shell_task_utils(scheduler):
    helper = shellTaskUtils.__new__(shellTaskUtils)
    setattr(helper, "_shellTaskUtils__scheduler", scheduler)
    return helper


def test_init_task_list_skips_scheduler_start_when_already_running(monkeypatch, tmp_path):
    scheduler = FakeScheduler(running=True)
    helper = _new_shell_task_utils(scheduler)

    monkeypatch.setattr("utils.shellTaskUtils.safe_data_dir", lambda *args, **kwargs: tmp_path)
    monkeypatch.setattr(
        "utils.shellTaskUtils.safe_join",
        lambda *args, **kwargs: Path(args[0]) / str(args[1]),
    )

    helper.init_task_list([])

    assert scheduler.start_count == 0


def test_init_task_list_starts_scheduler_once_when_stopped(monkeypatch, tmp_path):
    scheduler = FakeScheduler(running=False)
    helper = _new_shell_task_utils(scheduler)

    monkeypatch.setattr("utils.shellTaskUtils.safe_data_dir", lambda *args, **kwargs: tmp_path)
    monkeypatch.setattr(
        "utils.shellTaskUtils.safe_join",
        lambda *args, **kwargs: Path(args[0]) / str(args[1]),
    )

    helper.init_task_list([])

    assert scheduler.start_count == 1
