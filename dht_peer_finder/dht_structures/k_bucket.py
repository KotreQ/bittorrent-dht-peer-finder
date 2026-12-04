from enum import Enum, auto
from typing import Iterable, Iterator

from .node_id import NodeID
from .node_info import NodeInfo

K_BUCKET_SIZE = 20


class AddResult(Enum):
    ADDED = auto()
    UPDATED = auto()
    EXISTS = auto()
    FULL = auto()
    WRONG_BUCKET = auto()


class KBucket:
    def __init__(self, client_node_id: NodeID, common_bits: int):
        self.client_node_id = client_node_id
        self.common_bits = common_bits
        self.nodes: list[NodeInfo] = []

    def __len__(self) -> int:
        return len(self.nodes)

    def __iter__(self) -> Iterator[NodeInfo]:
        yield from self.nodes

    def add_node(
        self, node: NodeInfo, *, accept_closer: bool = False
    ) -> AddResult:
        common_bits = self.client_node_id.common_bits(node.node_id)

        # the node id is the identity; a known node that moved updates its address
        for index, existing_node in enumerate(self.nodes):
            if existing_node.node_id == node.node_id:
                if existing_node.ip_addr_port == node.ip_addr_port:
                    return AddResult.EXISTS

                self.nodes[index] = existing_node.with_address(node.ip_addr_port)
                return AddResult.UPDATED

        if len(self.nodes) >= K_BUCKET_SIZE:
            return AddResult.FULL

        if common_bits < self.common_bits:
            return AddResult.WRONG_BUCKET

        if common_bits > self.common_bits and not accept_closer:
            return AddResult.WRONG_BUCKET

        self.nodes.append(node)
        return AddResult.ADDED

    def mark_seen(self, node: NodeInfo) -> bool:
        for index, existing_node in enumerate(self.nodes):
            if existing_node.node_id == node.node_id:
                self.nodes[index] = existing_node.touch()
                return True

        return False

    def remove_nodes(self, node_ids: Iterable[NodeID]) -> int:
        node_ids = set(node_ids)
        kept_nodes = [
            node for node in self.nodes if node.node_id not in node_ids
        ]
        removed = len(self.nodes) - len(kept_nodes)
        self.nodes = kept_nodes
        return removed

    def pop_closer(self) -> list[NodeInfo]:
        closer_nodes: set[NodeInfo] = set()

        for node in self.nodes:
            common_bits = self.client_node_id.common_bits(node.node_id)
            if common_bits > self.common_bits:
                closer_nodes.add(node)

        popped_nodes: list[NodeInfo] = self.pop_nodes(closer_nodes)

        return popped_nodes

    def pop_nodes(self, nodes: Iterable[NodeInfo]) -> list[NodeInfo]:
        nodes = set(nodes)
        pop_indexes = [i for i, node in enumerate(self.nodes) if node in nodes]
        pop_indexes.sort(reverse=True)

        popped_nodes: list[NodeInfo] = []
        for pop_index in pop_indexes:
            popped_nodes.append(self.nodes.pop(pop_index))

        return popped_nodes
