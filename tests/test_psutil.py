import unittest

try:
    import psutil
except ModuleNotFoundError:
    psutil = None


@unittest.skipIf(psutil is None, "psutil is not installed")
class PsutilSmokeTests(unittest.TestCase):
    def test_collects_basic_node_metrics(self):
        cpu_usage = psutil.cpu_percent(interval=None)
        memory = psutil.virtual_memory()
        swap = psutil.swap_memory()
        disk_io = psutil.disk_io_counters(perdisk=True)
        network_io = psutil.net_io_counters(pernic=True)

        self.assertGreaterEqual(cpu_usage, 0)
        self.assertGreater(memory.total, 0)
        self.assertGreaterEqual(swap.total, 0)
        self.assertIsInstance(disk_io, dict)
        self.assertIsInstance(network_io, dict)


if __name__ == "__main__":
    unittest.main()
