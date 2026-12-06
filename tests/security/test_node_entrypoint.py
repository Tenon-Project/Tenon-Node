import inspect
from pathlib import Path
import unittest

import main
from node_agent.storage import initialize_storage
from node_agent.transport import NodeWebSocketClient

ROOT = Path(__file__).resolve().parents[2]


class NodeEntrypointTests(unittest.TestCase):
    def test_main_uses_node_agent_lifecycle(self):
        source = inspect.getsource(main)
        self.assertIn("run_node_agent", source)
        self.assertIn("initialize_storage", source)
        self.assertNotIn("from utils.websocket import WebSocket", source)
        self.assertNotIn("WebSocket(", source)

    def test_legacy_utils_websocket_module_removed(self):
        self.assertFalse((ROOT / "utils" / "websocket.py").exists())

    def test_transport_client_owns_connection_lifecycle(self):
        source = inspect.getsource(NodeWebSocketClient)
        self.assertIn("message_handler", source)
        self.assertIn("NodeRuntimeServices", source)
        self.assertIn("NodeActionDispatcher", source)
        self.assertNotIn("LegacyWebSocketAdapter", source)
        self.assertNotIn("utils.websocket", source)
        self.assertNotIn("WebSocket(", source)

    def test_storage_initializer_is_callable(self):
        self.assertTrue(callable(initialize_storage))


if __name__ == "__main__":
    unittest.main()
