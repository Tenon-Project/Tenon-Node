"""节点配置单例共享测试：写盘后的新值必须对所有既有 getter 可见。"""
from __future__ import annotations

import os
import tempfile
import unittest

from utils.config import config


class ConfigSharingTests(unittest.TestCase):
    """``config()`` 每次构造新实例，但解析结果必须共享。"""

    def setUp(self) -> None:
        self._saved = config._config__config  # noqa: SLF001 - 用例需要还原共享状态

    def tearDown(self) -> None:
        config._config__config = self._saved  # noqa: SLF001

    def test_previous_getter_sees_new_value_after_set(self) -> None:
        """先捕获 getter 再写值：旧 getter 必须返回新值。

        数据根切换正是这个顺序——websocket 客户端在启动时捕获
        ``config().get_config``，切根发生在很久之后。
        """
        with tempfile.TemporaryDirectory() as directory:
            cwd = os.getcwd()
            os.chdir(directory)
            try:
                with open("config.toml", "w", encoding="utf-8") as handle:
                    handle.write(
                        '[server]\nclient_token = "tok"\n'
                        '[plugin_runtime]\ndata_root = "/old/root"\n'
                    )
                captured = config().get_config
                self.assertEqual(captured()["plugin_runtime"]["data_root"], "/old/root")

                # 另起一个实例写值，模拟调度器侧更新配置。
                config().set_section_value("plugin_runtime", "data_root", "/new/root")

                self.assertEqual(captured()["plugin_runtime"]["data_root"], "/new/root")
                self.assertEqual(config().get_config()["plugin_runtime"]["data_root"], "/new/root")
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
