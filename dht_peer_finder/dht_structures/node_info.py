from dataclasses import dataclass, field, replace
from time import monotonic
from typing import Self

from .ip_addr_port import IP_ADDR_PORT_SIZE, IpAddrPort
from .node_id import NODE_ID_SIZE, NodeID

NODE_INFO_SIZE = NODE_ID_SIZE + IP_ADDR_PORT_SIZE


@dataclass(frozen=True, slots=True)
class NodeInfo:
    node_id: NodeID
    ip_addr_port: IpAddrPort = field(compare=False)
    last_seen_time: float = field(default=0.0, compare=False, repr=False)

    def __post_init__(self):
        if not isinstance(self.node_id, NodeID):
            raise ValueError(
                f"node id must be a NodeID, got {type(self.node_id).__name__}"
            )

        if not isinstance(self.ip_addr_port, IpAddrPort):
            raise ValueError(
                "ip address must be an IpAddrPort, "
                f"got {type(self.ip_addr_port).__name__}"
            )

    @classmethod
    def from_compact(cls, compact: bytes):
        if len(compact) != NODE_INFO_SIZE:
            raise ValueError(
                f"compact node info must be {NODE_INFO_SIZE} bytes, "
                f"got {len(compact)}"
            )

        return cls(
            NodeID(compact[:NODE_ID_SIZE]),
            IpAddrPort.from_compact(compact[NODE_ID_SIZE:]),
        )

    @classmethod
    def from_compact_list(cls, compact_list: bytes):
        if len(compact_list) % NODE_INFO_SIZE != 0:
            raise ValueError(
                f"compact node list length {len(compact_list)} is not a "
                f"multiple of {NODE_INFO_SIZE}"
            )

        return [
            cls.from_compact(compact_list[i : i + NODE_INFO_SIZE])
            for i in range(0, len(compact_list), NODE_INFO_SIZE)
        ]

    def to_compact(self) -> bytes:
        return self.node_id.node_id + self.ip_addr_port.to_compact()

    def touch(self) -> Self:
        """Return a copy marked as seen now. NodeInfo is immutable."""
        return replace(self, last_seen_time=monotonic())

    def with_address(self, ip_addr_port: IpAddrPort) -> Self:
        return replace(self, ip_addr_port=ip_addr_port)

    def get_seen_time_delta(self) -> float:
        return monotonic() - self.last_seen_time
