import importlib.util
import sys
import types
import unittest
from unittest.mock import patch


class LegacyADCSTests(unittest.TestCase):
    def _load_module(self):
        impacket = types.ModuleType("impacket")
        ldap = types.ModuleType("impacket.ldap")
        ldaptypes = types.ModuleType("impacket.ldap.ldaptypes")
        ldaptypes.LDAP_SID = object
        access = types.ModuleType("lib.adscan.accesscontrol")
        access.parse_accesscontrol = lambda *args: []
        access.parse_sd = lambda *args: {}
        access.process_sid = lambda *args: None
        modules = {
            "impacket": impacket,
            "impacket.ldap": ldap,
            "impacket.ldap.ldaptypes": ldaptypes,
            "lib": types.ModuleType("lib"),
            "lib.adscan": types.ModuleType("lib.adscan"),
            "lib.adscan.accesscontrol": access,
        }
        with patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location(
                "adcs_under_test", "scripts/lib/adscan/adcs.py"
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def test_template_export_skips_missing_security_descriptor(self):
        module = self._load_module()

        class LDAP:
            configurationnamingcontext = "DC=example,DC=local"
            conn = object()
            defaultdomainnamingcontext = "DC=example,DC=local"

            def query_generator(self, *args, **kwargs):
                yield {"name": "MissingSD"}
                yield {"name": "Valid", "nTSecurityDescriptor": b"sd"}

            def resolve_guid(self, value):
                return "resolved"

        records = list(module.ADCS.list_adcs_templates(LDAP()))

        self.assertEqual([record["name"] for record in records], ["Valid"])

    def test_ntauth_export_defines_schema_guid_context(self):
        module = self._load_module()

        class Subject:
            def get_attributes_for_oid(self, oid):
                return []

        class Attribute:
            subject = Subject()

            def public_key(self):
                return types.SimpleNamespace(key_size=2048)

        module.x509.load_der_x509_certificate = lambda value: Attribute()
        module.x509.oid = types.SimpleNamespace(
            NameOID=types.SimpleNamespace(COMMON_NAME=object())
        )
        module.RSAPublicKey = type(Attribute().public_key())

        class LDAP:
            configurationnamingcontext = "DC=example,DC=local"

            def query_generator(self, *args, **kwargs):
                yield {
                    "name": "NTAuth",
                    "distinguishedName": "CN=NTAuth,DC=example,DC=local",
                    "objectGUID": b"guid",
                    "cACertificate": b"cert",
                    "nTSecurityDescriptor": b"sd",
                    "whenCreated": "20260101000000",
                }

            def dn_to_domain(self, dn):
                return "example.local"

            def parse_guid(self, value):
                return "GUID"

        records = list(module.ADCS.list_adcs_ntauthstores(LDAP()))

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["guid"], "GUID")


if __name__ == "__main__":
    unittest.main()
