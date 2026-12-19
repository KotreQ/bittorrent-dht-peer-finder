from pathlib import Path

from dht_peer_finder import bootstrap_cli
from dht_peer_finder.dht_structures import IpAddrPort, NodeID, NodeInfo, RoutingTable


class FakeClient:
    def __init__(self, nodes: int = 1, cached_node_count: int = 0):
        self.node_id = NodeID(bytes(20))
        self.cached_node_count = cached_node_count
        self.routing_table = RoutingTable(self.node_id)
        for i in range(nodes):
            self.routing_table.add_node(
                NodeInfo(
                    NodeID(bytes([i + 1]) + bytes(19)),
                    IpAddrPort("10.0.0.1", 6881 + i),
                )
            )


class FailingClient:
    def __init__(self):
        raise OSError("network unreachable")


def test_success_prints_counts_and_returns_zero(monkeypatch, capsys, tmp_path: Path):
    monkeypatch.setattr(bootstrap_cli, "BitTorrentDHTClient", FakeClient)
    monkeypatch.setattr(bootstrap_cli, "DEFAULT_CACHE_PATH", str(tmp_path / "missing.bin"))

    assert bootstrap_cli.main() == 0

    output = capsys.readouterr().out
    assert "routing table: 1 nodes in 1 buckets" in output
    assert "10.0.0.1:6881" in output


def test_reports_saved_nodes_loaded_before_bootstrap(
    monkeypatch, capsys, tmp_path: Path
):
    monkeypatch.setattr(
        bootstrap_cli,
        "BitTorrentDHTClient",
        lambda: FakeClient(nodes=1, cached_node_count=17),
    )
    monkeypatch.setattr(bootstrap_cli, "DEFAULT_CACHE_PATH", str(tmp_path / "missing.bin"))

    assert bootstrap_cli.main() == 0
    assert "saved nodes loaded before bootstrap: 17" in capsys.readouterr().out


def test_empty_table_returns_one(monkeypatch, capsys, tmp_path: Path):
    monkeypatch.setattr(
        bootstrap_cli, "BitTorrentDHTClient", lambda: FakeClient(nodes=0)
    )
    monkeypatch.setattr(bootstrap_cli, "DEFAULT_CACHE_PATH", str(tmp_path / "missing.bin"))

    assert bootstrap_cli.main() == 1
    assert "no nodes learned" in capsys.readouterr().out


def test_exception_returns_one(monkeypatch, capsys):
    monkeypatch.setattr(bootstrap_cli, "BitTorrentDHTClient", FailingClient)

    assert bootstrap_cli.main() == 1
    assert "bootstrap failed: OSError: network unreachable" in capsys.readouterr().out
