from .exceptions import BencodeDecodingError
from .types import Bencodable, BencodableDict

MAX_DEPTH = 64


class _Reader:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def peek(self) -> int:
        if self.pos >= len(self.data):
            raise BencodeDecodingError("unexpected end of data")
        return self.data[self.pos]

    def take(self, length: int) -> bytes:
        end = self.pos + length

        if length < 0 or end > len(self.data):
            raise BencodeDecodingError(
                f"truncated value at byte {self.pos}: need {length} bytes, "
                f"have {len(self.data) - self.pos}"
            )

        chunk = self.data[self.pos : end]
        self.pos = end

        return chunk

    def read_int(self) -> int:
        self.pos += 1  # skip b"i"

        end = self.data.find(b"e", self.pos)
        if end == -1:
            raise BencodeDecodingError(f"unterminated integer at byte {self.pos - 1}")

        digits = self.data[self.pos : end]
        self.pos = end + 1

        body = digits[1:] if digits.startswith(b"-") else digits

        if not body or not body.isdigit():
            raise BencodeDecodingError(f"invalid integer {digits!r}")

        if len(body) > 1 and body.startswith(b"0"):
            raise BencodeDecodingError(f"integer {digits!r} has a leading zero")

        if digits.startswith(b"-") and body == b"0":
            raise BencodeDecodingError("negative zero is not bencodable")

        return int(digits)

    def read_bytes(self) -> bytes:
        colon = self.data.find(b":", self.pos)
        if colon == -1:
            raise BencodeDecodingError(f"missing ':' in string length at byte {self.pos}")

        length_digits = self.data[self.pos : colon]

        if not length_digits.isdigit():
            raise BencodeDecodingError(f"invalid string length {length_digits!r}")

        if len(length_digits) > 1 and length_digits.startswith(b"0"):
            raise BencodeDecodingError(f"string length {length_digits!r} has a leading zero")

        self.pos = colon + 1

        return self.take(int(length_digits))

    def read_list(self, depth: int, max_depth: int) -> list[Bencodable]:
        if depth >= max_depth:
            raise BencodeDecodingError(f"maximum nesting depth of {max_depth} exceeded")

        self.pos += 1  # skip b"l"

        items: list[Bencodable] = []
        while self.peek() != ord("e"):
            items.append(self.read_value(depth + 1, max_depth))

        self.pos += 1  # skip b"e"

        return items

    def read_dict(self, depth: int, max_depth: int) -> BencodableDict:
        if depth >= max_depth:
            raise BencodeDecodingError(f"maximum nesting depth of {max_depth} exceeded")

        self.pos += 1  # skip b"d"

        result: BencodableDict = {}
        while self.peek() != ord("e"):
            key = self.read_bytes()

            if key in result:
                raise BencodeDecodingError(f"duplicate dict key {key!r}")

            result[key] = self.read_value(depth + 1, max_depth)

        self.pos += 1  # skip b"e"

        return result

    def read_value(self, depth: int, max_depth: int) -> Bencodable:
        first_char = self.peek()

        if first_char == ord("i"):
            return self.read_int()

        elif first_char == ord("l"):
            return self.read_list(depth, max_depth)

        elif first_char == ord("d"):
            return self.read_dict(depth, max_depth)

        elif ord("0") <= first_char <= ord("9"):
            return self.read_bytes()

        else:
            raise BencodeDecodingError(f"invalid value at byte {self.pos}")


def decode(data: bytes, *, max_depth: int = MAX_DEPTH) -> Bencodable:
    if not isinstance(data, bytes):
        raise TypeError(f"expected bytes, got {type(data).__name__}")

    reader = _Reader(data)
    value = reader.read_value(0, max_depth)

    if reader.pos != len(data):
        raise BencodeDecodingError(f"trailing data at byte {reader.pos}")

    return value
