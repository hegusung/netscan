import importlib.util
import sys
import types
import unittest
from unittest.mock import patch


class GPOParserTests(unittest.TestCase):
    def _load_module(self):
        impacket = types.ModuleType("impacket")
        smbconnection = types.ModuleType("impacket.smbconnection")
        smbconnection.SessionError = type("SessionError", (Exception,), {})
        smb3 = types.ModuleType("impacket.smb3structs")
        smb3.FILE_READ_DATA = 1
        smb3.FILE_WRITE_DATA = 2
        lib = types.ModuleType("lib")
        smbscan = types.ModuleType("lib.smbscan")
        smb = types.ModuleType("lib.smbscan.smb")
        smb.SMBScan = object
        adscan = types.ModuleType("lib.adscan")
        kerberos = types.ModuleType("lib.adscan.kerberos")
        kerberos.KerberosServiceTicketCache = object
        search = types.ModuleType("lib.search_secret")
        search_secret = types.ModuleType("lib.search_secret.search_secret")
        search_secret.SearchSecret = object
        utils = types.ModuleType("utils")
        utils_utils = types.ModuleType("utils.utils")
        utils_utils.AuthFailure = type("AuthFailure", (Exception,), {})
        modules = {
            "impacket": impacket,
            "impacket.smbconnection": smbconnection,
            "impacket.smb3structs": smb3,
            "lib": lib,
            "lib.smbscan": smbscan,
            "lib.smbscan.smb": smb,
            "lib.adscan": adscan,
            "lib.adscan.kerberos": kerberos,
            "lib.search_secret": search,
            "lib.search_secret.search_secret": search_secret,
            "utils": utils,
            "utils.utils": utils_utils,
        }
        with patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location(
                "gpo_parser_under_test", "scripts/lib/adscan/gpo_parser.py"
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def test_registry_pol_keeps_firewall_and_applocker_changes(self):
        module = self._load_module()

        class Entry:
            def __init__(self, key, decoded, value_name="Enforced"):
                self.key = key
                self.decoded = decoded
                self.value_name = value_name

        firewall = Entry(
            "Software\\Policies\\Microsoft\\WindowsFirewall\\FirewallRules",
            "firewall-rule",
        )
        applocker = Entry(
            "Software\\Policies\\Microsoft\\Windows\\SRPV2\\Exe\\Rule1",
            b'<FilePathRule Name="rule" Description="desc" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="C:\\\\*" /></Conditions></FilePathRule>',
        )
        parser = module.GPOParser(None, None, "CN=GPO", "smb://gpo")
        parser.get_file = lambda path: (
            b"pol" if path == "Machine\\Registry.pol" else None
        )
        with patch.object(module, "parse_registry_pol", return_value=[firewall, applocker]):
            parser.resolve_registry_pol()

        self.assertEqual(
            {item["type"] for item in parser.gpo_changes},
            {"firewall", "applocker"},
        )

    def test_unknown_registry_action_is_ignored(self):
        module = self._load_module()
        parser = module.GPOParser(None, None, "CN=GPO", "smb://gpo")
        parser.get_file = lambda path: (
            b'<RegistrySettings><Registry><Properties action="X" hive="HKLM" key="K" name="N" value="V" /></Registry></RegistrySettings>'
            if path == "Machine\\Preferences\\Registry\\Registry.xml"
            else None
        )

        parser.resolve_registry_changes()

        self.assertEqual(parser.gpo_changes, [])

    def test_malformed_registry_xml_is_reported_and_skipped(self):
        module = self._load_module()
        parser = module.GPOParser(None, None, "CN=GPO", "smb://gpo")
        parser.get_file = lambda path: (
            b'<RegistrySettings><Registry><Properties action="U"'
            if path == "Machine\\Preferences\\Registry\\Registry.xml"
            else None
        )

        parser.resolve_registry_changes()

        self.assertEqual(parser.gpo_changes, [])
        self.assertEqual(
            parser.parse_errors[0]["path"],
            "Machine\\Preferences\\Registry\\Registry.xml",
        )


if __name__ == "__main__":
    unittest.main()
