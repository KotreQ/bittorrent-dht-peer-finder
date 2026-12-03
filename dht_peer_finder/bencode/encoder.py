from collections.abc import Mapping

from .exceptions import BencodeEncodingError
from .types import Bencodable


def _encode_dict(data: Mapping[str | bytes, Bencodable]) -> bytes:
    items: list[tuple[bytes, Bencodable]] = []

    for key, value in data.items():
        if isinstance(key, str):
            key = key.encode()
        if not isinstance(key, bytes):
            raise BencodeEncodingError(f"dict key {key!r} is not bytes")

        items.append((key, value))

    items.sort(key=lambda item: item[0])

    if len({key for key, _ in items}) != len(items):
        raise BencodeEncodingError("dict has duplicate keys after normalisation")

    return b"d" + b"".join(encode(key) + encode(value) for key, value in items) + b"e"


def encode(data: Bencodable) -> bytes:
    if isinstance(data, bool):
        raise BencodeEncodingError("bool is not bencodable")

    if isinstance(data, int):
        return b"i" + str(data).encode("ascii") + b"e"

    elif isinstance(data, bytes):
        return str(len(data)).encode("ascii") + b":" + data

    elif isinstance(data, str):
        return encode(data.encode())

    elif isinstance(data, (list, tuple)):
        return b"l" + b"".join(encode(item) for item in data) + b"e"

    elif isinstance(data, Mapping):
        return _encode_dict(data)

    else:
        raise BencodeEncodingError(f"unsupported type: {type(data).__name__}")
