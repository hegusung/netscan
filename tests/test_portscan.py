import importlib.util
import sys
import types
import unittest
from unittest.mock import patch


class PortscanTests(unittest.TestCase):
    def _load_module(self):
        utils = types.ModuleType("utils")
        output = types.ModuleType("utils.output")
        db = types.ModuleType("utils.db")

        class FakeOutput:
            errors = []
            writes = []

            @staticmethod
            def error(value):
                FakeOutput.errors.append(value)

            @staticmethod
            def write(value):
                FakeOutput.writes.append(value)

        output.Output = FakeOutput
        db.DB = object()
        modules = {
            "utils": utils,
            "utils.output": output,
            "utils.db": db,
        }
        with patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location(
                "portscan_under_test", "scripts/lib/portscan/portscan.py"
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module, FakeOutput

    def test_proxied_hostname_service_scan_uses_proxy_safe_argv(self):
        module, _ = self._load_module()
        seen = {}

        class FakeProcess:
            returncode = 0

            def communicate(self):
                return b"", b""

        def fake_popen(command, **kwargs):
            seen["command"] = command
            seen["kwargs"] = kwargs
            return FakeProcess()

        with patch.object(module, "is_proxychains", return_value=True), patch.object(
            module.PortScan, "_parse_nmap_xml", return_value=[]
        ), patch.object(module.subprocess, "Popen", side_effect=fake_popen):
            list(module.PortScan("dc.example.local", 443, 1).service_check())

        self.assertIn("--system-dns", seen["command"])
        self.assertIn("--resolve-all", seen["command"])
        self.assertIn("dc.example.local", seen["command"])
        self.assertFalse(seen["kwargs"]["shell"])

    def test_worker_preserves_hostname_and_resolved_ip(self):
        module, _ = self._load_module()
        inserted = {"scripts": [], "vulnerabilities": []}

        class FakeDB:
            @staticmethod
            def insert_port(value):
                pass

            @staticmethod
            def insert_script(value):
                inserted["scripts"].append(value)

            @staticmethod
            def insert_vulnerability(value):
                inserted["vulnerabilities"].append(value)

        class FakePortScan:
            def __init__(self, hostname, port, timeout):
                pass

            def check_open(self):
                return True

            def service_check(self):
                return iter(
                    [
                        (
                            "script",
                            {
                                "ip": "10.0.0.2",
                                "port": 443,
                                "service": "https",
                                "script": {"name": "banner", "output": "ok"},
                            },
                        ),
                        (
                            "vuln",
                            {
                                "ip": "10.0.0.2",
                                "port": 443,
                                "service": "https",
                                "vuln": {"name": "test", "description": "test"},
                            },
                        ),
                    ]
                )

        module.DB = FakeDB
        module.PortScan = FakePortScan
        module.portscan_worker(
            {"hostname": "dc.example.local", "port": 443},
            True,
            {},
            1,
        )

        self.assertEqual(inserted["scripts"][0]["host"], "dc.example.local")
        self.assertEqual(inserted["scripts"][0]["ip"], "10.0.0.2")
        self.assertEqual(inserted["vulnerabilities"][0]["host"], "dc.example.local")
        self.assertEqual(inserted["vulnerabilities"][0]["ip"], "10.0.0.2")
        self.assertEqual(
            inserted["vulnerabilities"][0]["url"], "dc.example.local:443"
        )

    def test_check_open_tries_all_resolved_addresses(self):
        module, _ = self._load_module()
        addresses = [
            (module.socket.AF_INET, module.socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443)),
            (module.socket.AF_INET, module.socket.SOCK_STREAM, 6, "", ("10.0.0.2", 443)),
        ]
        attempted = []

        class FakeSocket:
            def settimeout(self, timeout):
                pass

            def connect_ex(self, address):
                attempted.append(address)
                return 111 if len(attempted) == 1 else 0

            def close(self):
                pass

        with patch.object(module.socket, "getaddrinfo", return_value=addresses), patch.object(
            module.socket, "socket", return_value=FakeSocket()
        ):
            self.assertTrue(module.PortScan("dc.example.local", 443, 1).check_open())

        self.assertEqual(attempted, [("10.0.0.1", 443), ("10.0.0.2", 443)])


if __name__ == "__main__":
    unittest.main()
