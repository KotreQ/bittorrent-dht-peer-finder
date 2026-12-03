class BencodeError(ValueError):
    pass


class BencodeEncodingError(BencodeError):
    pass


class BencodeDecodingError(BencodeError):
    pass
