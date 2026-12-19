from dataclasses import dataclass, field
from ipaddress import IPv4Address

IP_ADDR_PORT_SIZE = 6
# port 0 appears on the wire and is not a usable destination, but must parse
_MIN_PORT = 0
_MAX_PORT = 65535


@dataclass(frozen=True, slots=True)
class IpAddrPort:
    ip: IPv4Address | str
    port: int = field(compare=True)

    def __post_init__(self):
        # normalise a dotted string to IPv4Address so equality and hashing are stable
        if isinstance(self.ip, str):
            object.__setattr__(self, "ip", IPv4Address(self.ip))

        elif not isinstance(self.ip, IPv4Address):
            raise ValueError(f"invalid ip address: {self.ip!r}")

        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise ValueError(f"port must be an int, got {type(self.port).__name__}")

        if not _MIN_PORT <= self.port <= _MAX_PORT:
            raise ValueError(f"port out of range: {self.port}")

    @classmethod
    def from_compact(cls, compact: bytes):
        if len(compact) != IP_ADDR_PORT_SIZE:
            raise ValueError(
                f"compact address must be {IP_ADDR_PORT_SIZE} bytes, "
                f"got {len(compact)}"
            )

        return cls(
            IPv4Address(compact[:4]),
            int.from_bytes(compact[4:], "big"),
        )

    def to_compact(self) -> bytes:
        return self.ip.packed + self.port.to_bytes(2, "big")

    def to_tuple(self) -> tuple[str, int]:
        return str(self.ip), self.port

    def __str__(self) -> str:
        return f"{self.ip}:{self.port}"
