from dht_peer_finder.dht_structures import IpAddrPort, NodeID, NodeInfo, RoutingTable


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
        node.ip_addr_port = IpAddrPort("10.0.0.2", 2000)
        table.remove_nodes([node])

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
