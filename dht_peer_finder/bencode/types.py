type Bencodable = str | int | bytes | list[Bencodable] | BencodableDict
type BencodableDict = dict[str | bytes, Bencodable]
