import inspect
from pathlib import Path
import unittest

import main
from node_agent.storage import initialize_storage
from node_agent.rpc.client_tunnel import NodeGrpcTunnelClient

ROOT = Path(__file__).resolve().parents[2]


class NodeEntrypointTests(unittest.TestCase):
    def test_main_uses_node_agent_lifecycle(self):
        source = inspect.getsource(main)
        self.assertIn("run_node_agent", source)
        self.assertIn("initialize_storage", source)
        self.assertNotIn("from utils.websocket import WebSocket", source)
        self.assertNotIn("WebSocket(", source)

    def test_legacy_ws_modules_removed(self):
        self.assertFalse((ROOT / "utils" / "websocket.py").exists())
        self.assertFalse((ROOT / "node_agent" / "transport" / "action_dispatcher.py").exists())
        self.assertFalse((ROOT / "node_agent" / "transport" / "multi_channel_client.py").exists())
        self.assertFalse((ROOT / "node_agent" / "transport" / "websocket_client.py").exists())

    def test_transport_client_owns_grpc_reverse_tunnel_lifecycle(self):
        source = inspect.getsource(NodeGrpcTunnelClient)
        self.assertIn("NodeRuntimeServices", source)
        self.assertIn("build_grpc_server", source)
        self.assertIn("open_reverse_downlink", source)
        self.assertNotIn("LegacyWebSocketAdapter", source)
        self.assertNotIn("utils.websocket", source)
        self.assertNotIn("WebSocket(", source)

    def test_storage_initializer_is_callable(self):
        self.assertTrue(callable(initialize_storage))


if __name__ == "__main__":
    unittest.main()
