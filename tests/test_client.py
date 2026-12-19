from pathlib import Path

import pytest

from dht_peer_finder import BitTorrentDHTClient, bencode
from dht_peer_finder.dht_packets import (
    KRPCErrorPacket,
    KRPCGetPeersQueryPacket,
    KRPCPacket,
)
from dht_peer_finder.dht_structures import IpAddrPort, NodeID, RoutingTable
from dht_peer_finder.utils.request import RequestHandler


class FakeSocket:
    def __init__(self):
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, addr: tuple[str, int]) -> None:
        self.sent.append((data, addr))


def make_client() -> BitTorrentDHTClient:
    client = object.__new__(BitTorrentDHTClient)
    client.node_id = NodeID(b"\x01" * 20)
    client.routing_table = RoutingTable(client.node_id)
    client.sock = FakeSocket()  # type: ignore[assignment]
    client.request_handler = RequestHandler()
    return client


class TestUnknownQuery:
    def test_get_peers_gets_error_204_instead_of_killing_the_listener(self):
        client = make_client()
        query = KRPCGetPeersQueryPacket(
            {b"id": b"\x02" * 20, b"info_hash": b"\x03" * 20}, b"\x00\x01"
        )

        client.handle_datagram(
            query.to_bencoded(), IpAddrPort("10.0.0.1", 6881)
        )

        assert len(client.sock.sent) == 1
        reply = KRPCPacket.from_bencoded(client.sock.sent[0][0])
        assert isinstance(reply, KRPCErrorPacket)
        assert reply.error_code == 204
        assert reply.transaction_id == b"\x00\x01"

    def test_malformed_packet_is_dropped(self):
        client = make_client()

        client.handle_datagram(b"not bencode", IpAddrPort("10.0.0.1", 6881))

        assert client.sock.sent == []

    def test_query_with_missing_arguments_is_dropped(self):
        client = make_client()
        raw = bencode.encode(
            {
                b"y": b"q",
                b"q": b"find_node",
                b"a": {b"id": b"\x02" * 20},
                b"t": b"\x00\x01",
            }
        )

        client.handle_datagram(raw, IpAddrPort("10.0.0.1", 6881))

        assert client.sock.sent == []


class TestCacheExport:
    def test_writes_the_table_and_leaves_no_temp_file(self, tmp_path: Path):
        client = make_client()
        from dht_peer_finder.dht_structures import NodeInfo

        node = NodeInfo(NodeID(b"\x02" * 20), IpAddrPort("10.0.0.1", 6881))
        client.routing_table.add_node(node)
        cache_path = tmp_path / "cache.bin"

        client.export_cache(str(cache_path))

        assert cache_path.read_bytes() == client.routing_table.export_data()
        assert not (tmp_path / "cache.bin.tmp").exists()
        assert NodeInfo.from_compact_list(cache_path.read_bytes()) == [node]

    def test_rejects_a_directory(self, tmp_path: Path):
        client = make_client()
        with pytest.raises(IsADirectoryError):
            client.export_cache(str(tmp_path))

    def test_overwrites_an_existing_cache(self, tmp_path: Path):
        client = make_client()
        cache_path = tmp_path / "cache.bin"
        cache_path.write_bytes(b"old")

        client.export_cache(str(cache_path))

        assert cache_path.read_bytes() == b""


class TestImportCache:
    def test_returns_saved_nodes_and_loads_them(self, tmp_path: Path):
        from dht_peer_finder.dht_structures import NodeInfo

        client = make_client()
        node = NodeInfo(NodeID(b"\x02" * 20), IpAddrPort("10.0.0.1", 6881))
        cache_path = tmp_path / "cache.bin"
        cache_path.write_bytes(node.to_compact())

        saved = client.import_cache(str(cache_path))

        assert saved == [node]
        assert client.routing_table.get_all_nodes() == [node]
