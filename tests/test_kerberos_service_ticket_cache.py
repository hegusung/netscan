import sys
import unittest
from pathlib import Path
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from lib.adscan.kerberos import KerberosServiceTicketCache  # noqa: E402


class FakePrincipal:
    def __init__(self, components, realm):
        self.components = [{"data": value.encode()} for value in components]
        self.realm = {"data": realm.encode()}

    def prettyPrint(self):
        return b"/".join(item["data"] for item in self.components) + b"@" + self.realm["data"]


class FakeCredential:
    def __init__(self, service, host, service_realm, client, endtime, marker):
        self.server = FakePrincipal([service, host], service_realm)
        self.client = client
        self.time = {"endtime": endtime}
        self.marker = marker

    def __getitem__(self, key):
        return getattr(self, key)

    def toTGS(self):
        return self.marker


class FakeCache:
    def __init__(self, principal, credentials):
        self.principal = principal
        self.credentials = credentials

    def getCredential(self, server, anySPN=True):
        server = server.upper().encode()
        for credential in self.credentials:
            if credential.server.prettyPrint().upper() == server:
                return credential
        return None


class KerberosServiceTicketCacheTests(unittest.TestCase):
    def setUp(self):
        self.client = FakePrincipal(["alice"], "CLIENT.REALM")
        self.primary = FakePrincipal(["alice"], "CLIENT.REALM")
        self.service_cache = FakeCache(self.primary, [])

    def load_cache(self, credentials):
        self.service_cache.credentials = credentials
        return patch(
            "lib.adscan.kerberos.CCache.loadFile",
            return_value=self.service_cache,
        )

    def test_selects_ticket_for_exact_service_hostname(self):
        ticket = FakeCredential(
            "cifs", "dc01.example.test", "CLIENT.REALM", self.client, 2**31, "tgs"
        )
        with self.load_cache([ticket]):
            cache = KerberosServiceTicketCache("ticket.ccache", "cifs")
            tgs, spn = cache.get_tgs(["dc01.example.test"])

        self.assertEqual(tgs, "tgs")
        self.assertEqual(spn, "cifs/dc01.example.test@CLIENT.REALM")

    def test_selects_cross_realm_service_ticket(self):
        ticket = FakeCredential(
            "ldap", "dc01.target.test", "TARGET.REALM", self.client, 2**31, "tgs"
        )
        with self.load_cache([ticket]):
            cache = KerberosServiceTicketCache("ticket.ccache", "ldap")
            tgs, spn = cache.get_tgs(["dc01.target.test"])

        self.assertEqual(tgs, "tgs")
        self.assertEqual(spn, "ldap/dc01.target.test@TARGET.REALM")

    def test_skips_expired_duplicate_when_a_valid_ticket_is_cached(self):
        expired = FakeCredential(
            "cifs", "dc01.example.test", "CLIENT.REALM", self.client, 1, "expired"
        )
        valid = FakeCredential(
            "cifs", "dc01.example.test", "CLIENT.REALM", self.client, 2**31, "valid"
        )
        with self.load_cache([expired, valid]):
            cache = KerberosServiceTicketCache("ticket.ccache", "cifs")
            tgs, _ = cache.get_tgs(["dc01.example.test"])

        self.assertEqual(tgs, "valid")

    def test_rejects_ticket_owned_by_a_different_client(self):
        other_client = FakePrincipal(["bob"], "CLIENT.REALM")
        ticket = FakeCredential(
            "ldap", "dc01.example.test", "CLIENT.REALM", other_client, 2**31, "tgs"
        )
        with self.load_cache([ticket]):
            cache = KerberosServiceTicketCache("ticket.ccache", "ldap")
            with self.assertRaisesRegex(ValueError, "client does not match"):
                cache.get_tgs(["dc01.example.test"])


if __name__ == "__main__":
    unittest.main()
