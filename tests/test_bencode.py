import pytest

from dht_peer_finder.bencode import (
    BencodeDecodingError,
    BencodeEncodingError,
    BencodeError,
    decode,
    encode,
)


class TestEncode:
    @pytest.mark.parametrize(
        "value, expected",
        [
            (b"", b"0:"),
            (b"spam", b"4:spam"),
            (b"\x00\xff", b"2:\x00\xff"),
            ("spam", b"4:spam"),
            ("é", b"2:\xc3\xa9"),
            (0, b"i0e"),
            (42, b"i42e"),
            (-7, b"i-7e"),
            ([], b"le"),
            ([b"spam", 42], b"l4:spami42ee"),
            ((b"a", 1), b"l1:ai1ee"),
            ({}, b"de"),
            ({b"a": 1}, b"d1:ai1ee"),
        ],
    )
    def test_regular_values(self, value, expected):
        assert encode(value) == expected

    def test_dict_keys_are_sorted_as_bytes(self):
        assert encode({b"aa": 1, b"b": 2, b"a": 3}) == b"d1:ai3e2:aai1e1:bi2ee"

    def test_str_keys_are_normalised_to_bytes(self):
        assert encode({"b": 2, "a": 1}) == b"d1:ai1e1:bi2ee"

    def test_nested_containers(self):
        value = {b"list": [b"x", {b"k": b"v"}], b"n": -1}
        assert encode(value) == b"d4:listl1:xd1:k1:vee1:ni-1ee"

    def test_returns_bytes(self):
        assert isinstance(encode({b"a": [1]}), bytes)

    @pytest.mark.parametrize("value", [True, False])
    def test_bool_is_rejected(self, value):
        with pytest.raises(BencodeEncodingError):
            encode(value)

    def test_bool_inside_container_is_rejected(self):
        with pytest.raises(BencodeEncodingError):
            encode([b"a", True])

    @pytest.mark.parametrize("value", [None, 1.5, float("nan"), object(), {1, 2}])
    def test_unsupported_types_are_rejected(self, value):
        with pytest.raises(BencodeEncodingError):
            encode(value)

    @pytest.mark.parametrize("value", [{1: b"a"}, {b"a": {None: 1}}])
    def test_non_bytes_dict_keys_are_rejected(self, value):
        with pytest.raises(BencodeEncodingError):
            encode(value)

    def test_duplicate_keys_after_normalisation_are_rejected(self):
        with pytest.raises(BencodeEncodingError):
            encode({b"a": 1, "a": 2})

    def test_encoding_error_is_a_bencode_error_and_value_error(self):
        with pytest.raises(BencodeError):
            encode(None)
        with pytest.raises(ValueError):
            encode(None)


class TestDecode:
    @pytest.mark.parametrize(
        "data, expected",
        [
            (b"0:", b""),
            (b"4:spam", b"spam"),
            (b"2:\x00\xff", b"\x00\xff"),
            (b"i0e", 0),
            (b"i42e", 42),
            (b"i-7e", -7),
            (b"le", []),
            (b"l4:spami42ee", [b"spam", 42]),
            (b"de", {}),
            (b"d1:ai1ee", {b"a": 1}),
            (b"d1:ai1e1:bl1:xee", {b"a": 1, b"b": [b"x"]}),
            (b"d0:i1ee", {b"": 1}),
            (b"d1:bl1:xd1:k1:vee1:ai3ee", {b"a": 3, b"b": [b"x", {b"k": b"v"}]}),
        ],
    )
    def test_regular_values(self, data, expected):
        assert decode(data) == expected

    def test_keys_are_bytes(self):
        result = decode(b"d1:ai1ee")
        assert list(result) == [b"a"]

    def test_nesting_at_depth_limit_is_accepted(self):
        data = b"l" * 65 + b"e" * 65

        expected = []
        for _ in range(64):
            expected = [expected]

        assert decode(data) == expected

    def test_nesting_past_depth_limit_is_rejected(self):
        data = b"l" * 66 + b"e" * 66
        with pytest.raises(BencodeDecodingError, match="nesting depth"):
            decode(data)

    def test_custom_depth_limit(self):
        with pytest.raises(BencodeDecodingError, match="nesting depth"):
            decode(b"l1:ae", max_depth=0)

    def test_decoding_error_is_a_bencode_error_and_value_error(self):
        with pytest.raises(BencodeError):
            decode(b"")
        with pytest.raises(ValueError):
            decode(b"")


class TestDecodeRejects:
    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"e",
            b"x",
            b"i",
            b"i1",
            b"i e",
            b"ie",
            b"1:",
            b"5:abc",
            b"l",
            b"l1:a",
            b"d",
            b"d1:a",
            b"d1:ai1e",
            b"d1:ai1e1:b",
            b"i1eX",
            b"1:a1:b",
            b"i03e",
            b"i-0e",
            b"i+5e",
            b"i 1e",
            b"03:abc",
            b"d1:ai1e1:ai2ee",
            b"d1:ai1e",
        ],
    )
    def test_malformed_input_raises_decoding_error(self, data):
        with pytest.raises(BencodeDecodingError):
            decode(data)

    @pytest.mark.parametrize("data", ["i1e", bytearray(b"i1e"), memoryview(b"i1e"), 1])
    def test_non_bytes_input_raises_type_error(self, data):
        with pytest.raises(TypeError):
            decode(data)


class TestRoundTrip:
    @pytest.mark.parametrize(
        "value",
        [
            b"",
            b"spam",
            b"\x00\x01\xfe\xff",
            b"a" * 300,
            0,
            1,
            -1,
            2**63,
            [],
            [b"a", 1, [b"b", [b"c"]]],
            {},
            {b"a": 1, b"b": b"", b"c": [b"x", -2], b"d": {b"e": {}}},
        ],
    )
    def test_encode_then_decode_is_identity(self, value):
        assert decode(encode(value)) == value

    def test_str_keys_decode_as_bytes(self):
        assert decode(encode({"a": 1, "b": [b"x"]})) == {b"a": 1, b"b": [b"x"]}
