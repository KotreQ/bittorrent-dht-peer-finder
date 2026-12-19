from dataclasses import FrozenInstanceError
from ipaddress import IPv4Address

import pytest

from dht_peer_finder.dht_structures import (
    AddResult,
    IpAddrPort,
    KBucket,
    NodeID,
    NodeInfo,
    RoutingTable,
)


def make_node(node_byte: bytes, ip: str, port: int) -> NodeInfo:
    return NodeInfo(NodeID(node_byte * 20), IpAddrPort(ip, port))


class TestNodeInfoIdentity:
    def test_same_node_id_is_equal_regardless_of_address(self):
        first = make_node(b"\x01", "10.0.0.1", 1000)
        second = make_node(b"\x01", "10.0.0.2", 2000)

        assert first == second
        assert hash(first) == hash(second)

    def test_different_node_id_is_not_equal(self):
        assert make_node(b"\x01", "10.0.0.1", 1000) != make_node(b"\x02", "10.0.0.1", 1000)

    def test_set_deduplicates_by_node_id(self):
        first = make_node(b"\x01", "10.0.0.1", 1000)
        second = make_node(b"\x01", "10.0.0.2", 2000)

        assert {first, second} == {first}


class TestRoutingTableIdentity:
    def test_readding_same_node_id_updates_address_without_duplicating(self):
        client = NodeID(bytes(20))
        table = RoutingTable(client)

        table.add_node(make_node(b"\x01", "10.0.0.1", 1000))
        table.add_node(make_node(b"\x01", "10.0.0.2", 2000))

        nodes = table.get_all_nodes()

        assert len(nodes) == 1
        assert nodes[0].node_id == NodeID(b"\x01" * 20)
        assert nodes[0].ip_addr_port == IpAddrPort("10.0.0.2", 2000)

    def test_nodes_are_still_removable_after_the_address_changes(self):
        client = NodeID(bytes(20))
        table = RoutingTable(client)
        node = make_node(b"\x01", "10.0.0.1", 1000)

        table.add_node(node)
        table.add_node(make_node(b"\x01", "10.0.0.2", 2000))
        table.remove_nodes([node.node_id])  # stale address, same node id

        assert table.get_all_nodes() == []


def node_id_with_bits(bits: list[int]) -> NodeID:
    raw = bytearray(20)
    for bit in bits:
        raw[bit // 8] |= 1 << (7 - bit % 8)
    return NodeID(bytes(raw))


def node_with_bits(bits: list[int], port: int) -> NodeInfo:
    return NodeInfo(node_id_with_bits(bits), IpAddrPort("10.0.0.1", port))


def brute_force_order(table: RoutingTable, target: NodeID) -> list[NodeInfo]:
    return sorted(
        table.get_all_nodes(), key=lambda node: node.node_id.distance(target)
    )


class TestClosestOrdering:
    def make_full_table(self) -> tuple[RoutingTable, NodeID]:
        client = NodeID(bytes(20))
        table = RoutingTable(client)

        # 20 nodes sharing no prefix with the client: fills bucket 0
        for i in range(20):
            extra_bits = [10 + j for j in range(5) if (i >> j) & 1]
            table.add_node(node_with_bits([0] + extra_bits, 3000 + i))

        # 21 nodes sharing one bit with the client: splits and fills bucket 1
        table.add_node(node_with_bits([0, 20], 4000))
        for i in range(21):
            extra_bits = [10 + j for j in range(5) if (i >> j) & 1]
            table.add_node(node_with_bits([1] + extra_bits, 5000 + i))

        # one node sharing two bits: bucket 2, closest of the lower two buckets
        table.add_node(node_with_bits([2], 6000))

        return table, node_id_with_bits([0])

    def test_counterexample_is_ordered_by_distance(self):
        table, target = self.make_full_table()

        assert [len(bucket.nodes) for bucket in table.k_buckets] == [20, 20, 1]

        closest = table.get_closest(target, 21)

        # the bucket-2 node (XOR a0...) is closer than every bucket-1 node (XOR c0...)
        assert closest[20].ip_addr_port.port == 6000
        assert [node.ip_addr_port.port for node in closest] == [
            node.ip_addr_port.port for node in brute_force_order(table, target)[:21]
        ]

    def test_clamped_last_bucket_is_ordered_by_distance(self):
        client = NodeID(bytes(20))
        table = RoutingTable(client)

        for i in range(20):
            extra_bits = [10 + j for j in range(5) if (i >> j) & 1]
            table.add_node(node_with_bits([0] + extra_bits, 3000 + i))

        table.add_node(node_with_bits([0, 20], 4000))

        for i in range(21):
            extra_bits = [10 + j for j in range(5) if (i >> j) & 1]
            table.add_node(node_with_bits([1] + extra_bits, 5000 + i))

        # bucket 2 is last, so it holds both common_bits == 2 and common_bits > 2 nodes
        table.add_node(node_with_bits([2], 6000))
        table.add_node(node_with_bits([2, 30], 6001))
        table.add_node(node_with_bits([2, 31], 6002))

        for target in (node_id_with_bits([0]), node_id_with_bits([0, 25]), NodeID(bytes(20))):
            assert list(table.iter_closest(target)) == brute_force_order(table, target)

    def test_random_tables_match_brute_force(self):
        import random

        rng = random.Random(1234)
        client = NodeID(rng.randbytes(20))
        table = RoutingTable(client)

        for _ in range(500):
            node = NodeInfo(
                NodeID(rng.randbytes(20)),
                IpAddrPort("10.0.0.1", rng.randrange(1, 65536)),
            )
            table.add_node(node)

        assert len(table.k_buckets) > 2

        targets = [client] + [NodeID(rng.randbytes(20)) for _ in range(50)]

        for target in targets:
            assert list(table.iter_closest(target)) == brute_force_order(table, target)


class TestNodeID:
    def test_rejects_wrong_length(self):
        with pytest.raises(ValueError):
            NodeID(bytes(19))

    def test_rejects_non_bytes(self):
        with pytest.raises(ValueError):
            NodeID("0" * 20)  # type: ignore[arg-type]

    def test_is_frozen(self):
        node_id = NodeID(bytes(20))
        with pytest.raises(FrozenInstanceError):
            node_id.node_id = bytes(20)  # type: ignore[misc]

    def test_equality_with_foreign_type_is_false(self):
        assert (NodeID(bytes(20)) == bytes(20)) is False

    def test_distance_and_common_bits(self):
        zero = NodeID(bytes(20))
        high_bit = NodeID(b"\x80" + bytes(19))
        assert zero.distance(high_bit) == 1 << 159
        assert zero.common_bits(high_bit) == 0
        assert zero.common_bits(zero) == 160

    def test_repr_is_hex(self):
        assert repr(NodeID(bytes(20))) == "NodeID(" + "00" * 20 + ")"


class TestIpAddrPort:
    def test_normalises_dotted_string(self):
        addr = IpAddrPort("10.0.0.1", 6881)
        assert addr.ip == IPv4Address("10.0.0.1")
        assert addr.to_tuple() == ("10.0.0.1", 6881)
        assert str(addr) == "10.0.0.1:6881"

    def test_compact_round_trip(self):
        addr = IpAddrPort("192.168.1.20", 51413)
        assert IpAddrPort.from_compact(addr.to_compact()) == addr

    def test_port_zero_is_parsed_from_the_wire(self):
        addr = IpAddrPort.from_compact(bytes(4) + bytes(2))
        assert addr.port == 0

    def test_invalid_values_raise_value_error(self):
        with pytest.raises(ValueError):
            IpAddrPort("999.0.0.1", 1)
        with pytest.raises(ValueError):
            IpAddrPort("10.0.0.1", -1)
        with pytest.raises(ValueError):
            IpAddrPort("10.0.0.1", 65536)
        with pytest.raises(ValueError):
            IpAddrPort("10.0.0.1", True)
        with pytest.raises(ValueError):
            IpAddrPort.from_compact(bytes(5))

    def test_equality_with_foreign_type_is_false(self):
        assert (IpAddrPort("10.0.0.1", 1) == ("10.0.0.1", 1)) is False


class TestNodeInfoV2:
    def test_is_frozen(self):
        info = make_node(b"\x01", "10.0.0.1", 1000)
        with pytest.raises(FrozenInstanceError):
            info.ip_addr_port = IpAddrPort("10.0.0.2", 2000)  # type: ignore[misc]

    def test_touch_returns_a_new_value_with_monotonic_time(self):
        info = make_node(b"\x01", "10.0.0.1", 1000)
        touched = info.touch()

        assert touched is not info
        assert info.last_seen_time == 0.0
        assert touched.last_seen_time > 0.0
        assert 0.0 <= touched.get_seen_time_delta() < 1.0

    def test_with_address_keeps_identity_and_last_seen(self):
        info = make_node(b"\x01", "10.0.0.1", 1000).touch()
        moved = info.with_address(IpAddrPort("10.0.0.2", 2000))

        assert moved.node_id == info.node_id
        assert moved.ip_addr_port == IpAddrPort("10.0.0.2", 2000)
        assert moved.last_seen_time == info.last_seen_time

    def test_compact_round_trip(self):
        info = make_node(b"\x01", "10.0.0.1", 1000)
        compact = info.to_compact()

        assert len(compact) == 26
        assert NodeInfo.from_compact(compact) == info
        assert NodeInfo.from_compact_list(compact * 2) == [info, info]

    def test_malformed_compact_data_raises_value_error(self):
        with pytest.raises(ValueError):
            NodeInfo.from_compact(bytes(25))
        with pytest.raises(ValueError):
            NodeInfo.from_compact_list(bytes(27))


class TestKBucketAddResult:
    def make_bucket(self, common_bits: int = 0) -> KBucket:
        return KBucket(NodeID(bytes(20)), common_bits)

    def test_added_and_exists(self):
        bucket = self.make_bucket()
        node = node_with_bits([0], 1000)

        assert bucket.add_node(node) is AddResult.ADDED
        assert bucket.add_node(node) is AddResult.EXISTS
        assert len(bucket.nodes) == 1

    def test_updated_on_address_change(self):
        bucket = self.make_bucket()
        bucket.add_node(node_with_bits([0], 1000))
        moved = node_with_bits([0], 2000)

        assert bucket.add_node(moved) is AddResult.UPDATED
        assert len(bucket.nodes) == 1
        assert bucket.nodes[0].ip_addr_port.port == 2000

    def test_full_when_at_capacity(self):
        bucket = self.make_bucket()
        for i in range(20):
            extra_bits = [10 + j for j in range(5) if (i >> j) & 1]
            assert bucket.add_node(node_with_bits([0] + extra_bits, 3000 + i)) is AddResult.ADDED

        extra_bits = [10 + j for j in range(5) if (20 >> j) & 1]
        assert bucket.add_node(node_with_bits([0] + extra_bits, 4000)) is AddResult.FULL

    def test_wrong_bucket_for_farther_and_closer_nodes(self):
        bucket = self.make_bucket(common_bits=3)

        assert bucket.add_node(node_with_bits([1], 1000)) is AddResult.WRONG_BUCKET
        assert bucket.add_node(node_with_bits([5], 1001)) is AddResult.WRONG_BUCKET
        assert bucket.add_node(node_with_bits([3], 1002)) is AddResult.ADDED

    def test_accept_closer_allows_closer_nodes(self):
        bucket = self.make_bucket(common_bits=3)
        assert (
            bucket.add_node(node_with_bits([5], 1000), accept_closer=True)
            is AddResult.ADDED
        )

    def test_mark_seen_replaces_the_entry(self):
        bucket = self.make_bucket()
        node = node_with_bits([0], 1000)
        bucket.add_node(node)

        assert bucket.mark_seen(node) is True
        assert bucket.nodes[0] is not node
        assert bucket.nodes[0].last_seen_time > 0
        assert bucket.mark_seen(node_with_bits([1], 1001)) is False


class TestRoutingTableOutcomes:
    def fill_bucket_0(self, table: RoutingTable) -> None:
        for i in range(20):
            extra_bits = [10 + j for j in range(5) if (i >> j) & 1]
            assert (
                table.add_node(node_with_bits([0] + extra_bits, 3000 + i))
                is AddResult.ADDED
            )

    def test_add_returns_added_updated_and_exists(self):
        table = RoutingTable(NodeID(bytes(20)))
        node = node_with_bits([0], 1000)

        assert table.add_node(node) is AddResult.ADDED
        assert table.add_node(node) is AddResult.EXISTS
        assert table.add_node(node_with_bits([0], 2000)) is AddResult.UPDATED

    def test_full_bucket_returns_full_and_keeps_the_table_unchanged(self):
        table = RoutingTable(NodeID(bytes(20)))
        self.fill_bucket_0(table)

        result = table.add_node(node_with_bits([0, 20], 4000))

        assert result is AddResult.FULL
        assert len(table) == 20
        assert len(table.k_buckets) == 2
        assert [len(bucket) for bucket in table.k_buckets] == [20, 0]

    def test_eviction_candidates_are_least_recently_seen_first(self):
        table = RoutingTable(NodeID(bytes(20)))
        self.fill_bucket_0(table)

        seen_node = table.get_all_nodes()[-1]
        assert table.mark_seen(seen_node) is True

        candidates = table.eviction_candidates(0)

        assert len(candidates) == 20
        assert candidates[-1].node_id == seen_node.node_id

    def test_eviction_and_retry_adds_the_node(self):
        table = RoutingTable(NodeID(bytes(20)))
        self.fill_bucket_0(table)
        node = node_with_bits([0, 20], 4000)

        assert table.add_node(node) is AddResult.FULL

        dead = table.eviction_candidates(0)[0]
        assert table.remove_nodes([dead.node_id]) == 1
        assert table.add_node(node) is AddResult.ADDED
        assert len(table) == 20

    def test_remove_nodes_accepts_ids_and_returns_the_count(self):
        table = RoutingTable(NodeID(bytes(20)))
        nodes = [node_with_bits([0, 10 + j], 1000 + j) for j in range(3)]
        for node in nodes:
            table.add_node(node)

        removed = table.remove_nodes(node.node_id for node in nodes[:2])

        assert removed == 2
        assert [node.node_id for node in table] == [nodes[2].node_id]

    def test_len_and_iteration_cover_every_bucket(self):
        table = RoutingTable(NodeID(bytes(20)))
        self.fill_bucket_0(table)
        table.add_node(node_with_bits([0, 20], 4000))  # splits, then FULL
        table.add_node(node_with_bits([1], 5000))      # fills the new bucket

        assert len(table) == 21
        assert len(list(table)) == 21
        assert len(list(table.iter_buckets())) == 2

    def test_eviction_candidates_rejects_unknown_bucket(self):
        table = RoutingTable(NodeID(bytes(20)))
        with pytest.raises(IndexError):
            table.eviction_candidates(1)
