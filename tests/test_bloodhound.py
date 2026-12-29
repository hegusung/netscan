import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


class BloodHoundTests(unittest.TestCase):
    def _load_utils(self, search):
        utils = types.ModuleType("utils")
        db = types.ModuleType("utils.db")

        class FakeElasticsearch:
            @staticmethod
            def search(query):
                return search(query)

        db.Elasticsearch = FakeElasticsearch
        with patch.dict(
            sys.modules,
            {"utils": utils, "utils.db": db},
        ):
            spec = importlib.util.spec_from_file_location(
                "bloodhound_utils_under_test",
                "scripts/lib/es_query/bloodhound_utils.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def _load_exporter(self, records):
        tqdm = types.ModuleType("tqdm")

        class Progress:
            def __init__(self, *args, **kwargs):
                pass

            def update(self, *args, **kwargs):
                pass

            def close(self):
                pass

        tqdm.tqdm = Progress
        utils = types.ModuleType("utils")
        db = types.ModuleType("utils.db")
        output = types.ModuleType("utils.output")

        class FakeElasticsearch:
            @staticmethod
            def count(query):
                return len(records)

            @staticmethod
            def search(query):
                return records

        class FakeOutput:
            @staticmethod
            def write(value):
                pass

        db.Elasticsearch = FakeElasticsearch
        output.Output = FakeOutput
        lib = types.ModuleType("lib")
        es_query = types.ModuleType("lib.es_query")
        bh_utils = types.ModuleType("lib.es_query.bloodhound_utils")
        bh_utils.resolve_sid_from_dn = lambda *args: []
        bh_utils.process_aces = lambda session, aces: aces
        adscan = types.ModuleType("lib.adscan")
        ou = types.ModuleType("lib.adscan.ou")
        ou.OU = object
        ou.GPO = object
        impacket = types.ModuleType("impacket")
        ldap = types.ModuleType("impacket.ldap")
        ldaptypes = types.ModuleType("impacket.ldap.ldaptypes")
        ldaptypes.SR_SECURITY_DESCRIPTOR = object

        modules = {
            "tqdm": tqdm,
            "utils": utils,
            "utils.db": db,
            "utils.output": output,
            "lib": lib,
            "lib.es_query": es_query,
            "lib.es_query.bloodhound_utils": bh_utils,
            "lib.adscan": adscan,
            "lib.adscan.ou": ou,
            "impacket": impacket,
            "impacket.ldap": ldap,
            "impacket.ldap.ldaptypes": ldaptypes,
        }
        with patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location(
                "bloodhound_under_test", "scripts/lib/es_query/bloodhound.py"
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def test_affected_computers_query_is_session_scoped(self):
        captured = {}

        def search(query):
            captured["query"] = query
            return []

        module = self._load_utils(search)
        module.get_affected_computers(
            "session-A", "DC=example,DC=local", "S-1-5-21-1"
        )
        must = captured["query"]["query"]["bool"]["must"]
        matches = [clause.get("match", {}) for clause in must]
        self.assertIn({"session.keyword": "session-A"}, matches)
        self.assertIn({"doc_type.keyword": "domain_host"}, matches)

    def test_resolver_cache_is_session_scoped(self):
        def search(query):
            must = query["query"]["bool"]["must"]
            session = next(
                clause["match"]["session.keyword"]
                for clause in must
                if "session.keyword" in clause["match"]
            )
            doc_type = "domain_user" if session == "session-A" else "domain_group"
            return [{"_source": {"doc_type": doc_type}}]

        module = self._load_utils(search)
        first = module.process_aces(
            "session-A", [{"PrincipalSID": "S-1-5-21-1"}]
        )
        second = module.process_aces(
            "session-B", [{"PrincipalSID": "S-1-5-21-1"}]
        )
        self.assertEqual(first[0]["PrincipalType"], "User")
        self.assertEqual(second[0]["PrincipalType"], "Group")

    def test_group_export_skips_and_reports_malformed_record(self):
        records = [
            {
                "_id": "group-1",
                "_source": {
                    "sid": "S-1-2",
                    "domain": "MISSING.LOCAL",
                    "groupname": "Operators",
                    "dn": "CN=Operators,DC=missing,DC=local",
                    "members": [],
                    "tags": [],
                    "aces": {"aces": [], "is_acl_protected": False},
                },
            }
        ]
        module = self._load_exporter(records)
        with tempfile.TemporaryDirectory() as directory:
            output = []
            module.export_bloodhound_groups(
                "session-A", Path(directory), [], {}, {}, output
            )
            report = json.loads(
                (Path(directory) / "session-A_bloodhound_skipped.json").read_text()
            )

        self.assertEqual(report["session"], "session-A")
        self.assertEqual(report["skipped"][0]["record_id"], "group-1")
        self.assertIn("domain", report["skipped"][0]["reason"])
        self.assertTrue(any(item[0] == "Skipped" for item in output))

    def test_enrollment_service_missing_template_is_reported(self):
        source = {
            "guid": "CA-GUID",
            "domain": "example.local",
            "name": "CA",
            "dn": "CN=CA,CN=Enrollment Services,DC=example,DC=local",
            "description": "",
            "flags": [],
            "caname": "CA",
            "dnshostname": "ca.example.local",
            "certthumbprints": [],
            "certname": "",
            "certchain": [],
            "hasbasicconstraints": False,
            "basicconstraintpathlength": 0,
            "aces": {"aces": [], "is_acl_protected": False},
            "certificate_templates": ["MissingTemplate"],
        }
        module = self._load_exporter([{"_id": "ca-1", "_source": source}])
        with tempfile.TemporaryDirectory() as directory:
            output = []
            module.export_bloodhound_enrollment_services(
                "session-A",
                Path(directory),
                [{"name": "EXAMPLE.LOCAL", "sid": "S-1-5-21-1"}],
                {},
                {},
                output,
            )
            report = json.loads(
                (Path(directory) / "session-A_bloodhound_skipped.json").read_text()
            )

        self.assertEqual(report["skipped"][0]["record_id"], "ca-1")
        self.assertIn("template", report["skipped"][0]["reason"])

    def test_rootca_missing_acl_is_reported(self):
        source = {
            "guid": "CA-GUID",
            "domain": "example.local",
            "name": "CA",
            "dn": "CN=CA,CN=Certification Authorities,DC=example,DC=local",
            "description": "",
            "certthumbprints": [],
            "certname": "",
            "certchain": [],
            "hasbasicconstraints": False,
            "basicconstraintpathlength": 0,
            "aces": {},
        }
        module = self._load_exporter([{"_id": "ca-1", "_source": source}])
        with tempfile.TemporaryDirectory() as directory:
            module.export_bloodhound_rootcas(
                "session-A",
                Path(directory),
                [{"name": "EXAMPLE.LOCAL", "sid": "S-1-5-21-1"}],
                {},
                [],
            )
            report = json.loads(
                (Path(directory) / "session-A_bloodhound_skipped.json").read_text()
            )

        self.assertEqual(report["skipped"][0]["record_id"], "ca-1")
        self.assertIn("ACL", report["skipped"][0]["reason"])

    def test_rootca_uses_canonical_basic_constraints_name(self):
        source = {
            "guid": "CA-GUID",
            "domain": "example.local",
            "name": "CA",
            "dn": "CN=CA,CN=Certification Authorities,DC=example,DC=local",
            "description": "",
            "certthumbprints": [],
            "certname": "",
            "certchain": [],
            "hasbasicconstraints": True,
            "basicconstraintpathlength": 3,
            "aces": {"aces": [], "is_acl_protected": False},
        }
        module = self._load_exporter([{"_id": "ca-1", "_source": source}])
        with tempfile.TemporaryDirectory() as directory:
            module.export_bloodhound_rootcas(
                "session-A",
                Path(directory),
                [{"name": "EXAMPLE.LOCAL", "sid": "S-1-5-21-1"}],
                {},
                [],
            )
            payload = json.loads(
                (Path(directory) / "session-A_bloodhound_rootcas.json").read_text()
            )

        self.assertIn("hasbasicconstraints", payload["data"][0]["Properties"])
        self.assertNotIn("hasbasicconstrains", payload["data"][0]["Properties"])

    def test_rootca_missing_guid_is_reported(self):
        module = self._load_exporter(
            [{"_id": "ca-1", "_source": {"domain": "example.local"}}]
        )
        with tempfile.TemporaryDirectory() as directory:
            module.export_bloodhound_rootcas(
                "session-A",
                Path(directory),
                [{"name": "EXAMPLE.LOCAL", "sid": "S-1-5-21-1"}],
                {},
                [],
            )
            report = json.loads(
                (Path(directory) / "session-A_bloodhound_skipped.json").read_text()
            )

        self.assertEqual(report["skipped"][0]["record_id"], "ca-1")


if __name__ == "__main__":
    unittest.main()
