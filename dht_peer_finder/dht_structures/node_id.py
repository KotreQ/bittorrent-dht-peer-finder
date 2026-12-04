from dataclasses import dataclass, field
from typing import Self

NODE_ID_SIZE = 20
NODE_ID_BITS = NODE_ID_SIZE * 8


@dataclass(frozen=True, slots=True)
class NodeID:
    node_id: bytes
    _value: int = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        if not isinstance(self.node_id, bytes):
            raise ValueError(
                f"node id must be bytes, got {type(self.node_id).__name__}"
            )

        if len(self.node_id) != NODE_ID_SIZE:
            raise ValueError(
                f"node id must be {NODE_ID_SIZE} bytes, got {len(self.node_id)}"
            )

        # cached because distance() is called for every comparison and sort key
        object.__setattr__(self, "_value", int.from_bytes(self.node_id, "big"))

    def distance(self, other: Self) -> int:
        return self._value ^ other._value

    def common_bits(self, other: Self) -> int:
        return NODE_ID_BITS - self.distance(other).bit_length()

    def __repr__(self) -> str:
        return f"NodeID({self.node_id.hex()})"
