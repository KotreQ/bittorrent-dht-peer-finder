from pathlib import Path

import pytest

from dht_peer_finder import BITTORRENT_BOOTSTRAP_ADDRS
from dht_peer_finder.bootstrap_nodes import (
    DEFAULT_BOOTSTRAP_PORT,
    load_bootstrap_nodes,
)


class TestPackagedList:
    def test_default_file_loads_nodes(self):
        nodes = load_bootstrap_nodes()

        assert nodes
        assert all(isinstance(host, str) and host for host, _ in nodes)
        assert all(1 <= port <= 65535 for _, port in nodes)

    def test_default_file_contains_known_bootstrap_nodes(self):
        nodes = set(load_bootstrap_nodes())

        assert ("dht.libtorrent.org", 25401) in nodes
        assert ("dht.transmissionbt.com", 6881) in nodes

    def test_module_constant_is_loaded_from_the_file(self):
        assert BITTORRENT_BOOTSTRAP_ADDRS == load_bootstrap_nodes()

    def test_default_list_has_no_duplicates(self):
        nodes = load_bootstrap_nodes()
        assert len(nodes) == len(set(nodes))


class TestParsing:
    def write(self, tmp_path: Path, text: str) -> Path:
        path = tmp_path / "nodes.txt"
        path.write_text(text, encoding="utf-8")
        return path

    def test_comments_blank_lines_and_default_port(self, tmp_path):
        path = self.write(
            tmp_path,
            """
            # comment
            example.com

            other.example:1234  # inline comment
            """,
        )

        assert load_bootstrap_nodes(path) == [
            ("example.com", DEFAULT_BOOTSTRAP_PORT),
            ("other.example", 1234),
        ]

    def test_ip_literal_is_accepted(self, tmp_path):
        path = self.write(tmp_path, "192.0.2.10:6881\n")
        assert load_bootstrap_nodes(path) == [("192.0.2.10", 6881)]

    def test_empty_file_returns_empty_list(self, tmp_path):
        path = self.write(tmp_path, "# only a comment\n\n")
        assert load_bootstrap_nodes(path) == []

    @pytest.mark.parametrize(
        "text",
        [
            "host:not-a-port\n",
            "host:0\n",
            "host:70000\n",
            ":6881\n",
        ],
    )
    def test_invalid_lines_raise_value_error(self, tmp_path, text):
        path = self.write(tmp_path, text)
        with pytest.raises(ValueError):
            load_bootstrap_nodes(path)

    def test_missing_file_raises_file_not_found(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_bootstrap_nodes(tmp_path / "missing.txt")
