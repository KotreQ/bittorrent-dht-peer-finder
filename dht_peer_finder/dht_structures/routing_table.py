from itertools import islice
from typing import Callable, Iterable

from .k_bucket import AddResult, KBucket
from .node_id import NODE_ID_SIZE, NodeID
from .node_info import NodeInfo


class RoutingTable:
    def __init__(
        self,
        client_node_id: NodeID,
        *,
        active_node_checker: Callable[
            [Iterable[NodeInfo]], list[bool]
        ] = lambda nodes: [True for node in nodes],
    ):
        self.client_node_id = client_node_id
        self.k_buckets: list[KBucket] = [KBucket(self.client_node_id, 0)]

        self.active_node_checker = active_node_checker

    def _get_bucket_index(self, node_id: NodeID) -> int:
        common_bits = self.client_node_id.common_bits(node_id)
        return min(common_bits, len(self.k_buckets) - 1)

    def _add_bucket(self):
        if len(self.k_buckets) >= NODE_ID_SIZE * 8:
            raise IndexError("Max number of buckets reached")

        last_k_bucket = self.k_buckets[-1]
        new_k_bucket = KBucket(self.client_node_id, len(self.k_buckets))

        for node in last_k_bucket.pop_closer():
            new_k_bucket.add_node(node, accept_closer=True)

        self.k_buckets.append(new_k_bucket)

    def add_node(self, node_info: NodeInfo):
        k_bucket_index = self._get_bucket_index(node_info.node_id)
        is_last_bucket = k_bucket_index == len(self.k_buckets) - 1

        k_bucket = self.k_buckets[k_bucket_index]

        result = k_bucket.add_node(node_info, accept_closer=is_last_bucket)

        if result is AddResult.FULL:
            if is_last_bucket:
                self._add_bucket()
                self.add_node(node_info)  # retry after adding new k-bucket
            elif self.purge_k_bucket(k_bucket):
                k_bucket.add_node(node_info)  # retry if purged any nodes

        elif result is AddResult.WRONG_BUCKET:
            raise ValueError(
                f"node {node_info.node_id!r} does not belong in bucket "
                f"{k_bucket_index}"
            )

    def remove_nodes(self, node_ids: Iterable[NodeID]):
        node_ids = set(node_ids)
        for k_bucket in self.k_buckets:
            k_bucket.pop_nodes(node_ids)

    def mark_seen(self, node_info: NodeInfo) -> bool:
        for k_bucket in self.k_buckets:
            if k_bucket.mark_seen(node_info):
                return True

        return False

    def purge_k_bucket(self, k_bucket: KBucket) -> list[NodeInfo]:
        nodes = k_bucket.nodes

        inactive_nodes: list[NodeInfo] = []

        for node_info, is_active in zip(nodes, self.active_node_checker(nodes)):
            if not is_active:
                inactive_nodes.append(node_info)

        return k_bucket.pop_nodes(inactive_nodes)

    def _bucket_distance_key(
        self, k_bucket_index: int, target_node_id: NodeID
    ) -> int:
        node_id_bits = NODE_ID_SIZE * 8

        # XOR of client and target: a node in bucket j shares bits 0..j-1 with the
        # client, so those bits of the node's distance are exactly these bits.
        client_target_xor = int.from_bytes(
            self.client_node_id.node_id, "big"
        ) ^ int.from_bytes(target_node_id.node_id, "big")

        shift = node_id_bits - k_bucket_index
        # keep bits 0..j-1 and zero the rest: the distance prefix shared by the bucket
        distance_prefix = (client_target_xor >> shift) << shift

        is_last_k_bucket = k_bucket_index == len(self.k_buckets) - 1
        if is_last_k_bucket:
            # the last bucket also accepts nodes closer than its own index, so bit j
            # is not fixed there; only the shared prefix is a valid lower bound
            return distance_prefix

        # every node in a regular bucket differs from the client at bit j, so its
        # distance has 1 ^ target_bit there instead of the client's target_bit
        target_bit = (client_target_xor >> (shift - 1)) & 1
        return distance_prefix | ((1 - target_bit) << (shift - 1))

    def iter_closest(self, node_id: NodeID) -> Iterable[NodeInfo]:
        # buckets cover disjoint distance ranges, so ordering them by their fixed
        # prefix and then sorting each bucket gives the global distance order
        k_bucket_indexes = sorted(
            range(len(self.k_buckets)),
            key=lambda k_bucket_index: self._bucket_distance_key(
                k_bucket_index, node_id
            ),
        )

        for k_bucket_index in k_bucket_indexes:
            yield from sorted(
                self.k_buckets[k_bucket_index].nodes,
                key=lambda node_info: node_info.node_id.distance(node_id),
            )

    def get_closest(self, node_id: NodeID, max_count: int = 1) -> list[NodeInfo]:
        return list(islice(self.iter_closest(node_id), max_count))

    def get_all_nodes(self) -> list[NodeInfo]:
        return sum((k_bucket.nodes for k_bucket in self.k_buckets), start=[])

    def export_data(self) -> bytes:
        return b"".join(
            node_info.to_compact()
            for k_bucket in self.k_buckets
            for node_info in k_bucket.nodes
        )

    def import_data(self, data: bytes):
        for node_info in NodeInfo.from_compact_list(data):
            self.add_node(node_info)
