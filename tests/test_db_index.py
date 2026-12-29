import configparser
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from utils.db import Config, Elasticsearch  # noqa: E402


class FakeIndices:
    def __init__(self, exists):
        self._exists = exists
        self.created = None
        self.updated = None

    def exists(self, index):
        return self._exists

    def create(self, **kwargs):
        self.created = kwargs

    def put_settings(self, **kwargs):
        self.updated = kwargs


class FakeClient:
    def __init__(self, indices):
        self.indices = indices


class ElasticsearchReplicaTests(unittest.TestCase):
    def _config(self, replicas=None):
        config = configparser.ConfigParser()
        value = "[Elasticsearch]\n"
        if replicas is not None:
            value += f"replicas = {replicas}\n"
        config.read_string(value)
        return config

    def test_existing_index_replica_setting_is_updated(self):
        indices = FakeIndices(exists=True)
        client = FakeClient(indices)
        with (
            patch.object(Config, "config", self._config(), create=True),
            patch.object(Elasticsearch, "get_es_instance", return_value=(client, "pentest")),
            patch("utils.db.Output.minor"),
        ):
            Elasticsearch.check_index()

        self.assertEqual(
            indices.updated,
            {
                "index": "pentest",
                "settings": {
                    "number_of_replicas": 0,
                    "refresh_interval": "5s",
                },
            },
        )

    def test_new_index_uses_configured_replica_count(self):
        indices = FakeIndices(exists=False)
        client = FakeClient(indices)
        with (
            patch.object(Config, "config", self._config(2), create=True),
            patch.object(Elasticsearch, "get_es_instance", return_value=(client, "pentest")),
            patch("utils.db.Output.minor"),
        ):
            Elasticsearch.check_index()

        self.assertEqual(
            indices.created["body"]["settings"],
            {
                "number_of_replicas": 2,
                "refresh_interval": "5s",
                "number_of_shards": 1,
            },
        )


if __name__ == "__main__":
    unittest.main()
