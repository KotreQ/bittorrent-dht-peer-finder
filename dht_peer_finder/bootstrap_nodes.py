from importlib.resources import files
from pathlib import Path

DEFAULT_BOOTSTRAP_PORT = 6881


def load_bootstrap_nodes(
    source: str | Path | None = None,
) -> list[tuple[str, int]]:
    """Read bootstrap node addresses from a text file.

    With no argument the packaged `bootstrap_nodes.txt` is used. Each non-empty
    line is `host[:port]`; `#` starts a comment and the port defaults to 6881.
    """
    if source is None:
        text = (
            files("dht_peer_finder")
            .joinpath("bootstrap_nodes.txt")
            .read_text(encoding="utf-8")
        )
    else:
        text = Path(source).read_text(encoding="utf-8")

    nodes: list[tuple[str, int]] = []

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        host, separator, port_text = line.rpartition(":")

        if separator:
            if not port_text.isdigit():
                raise ValueError(
                    f"line {line_number}: invalid port in {raw_line!r}"
                )
            port = int(port_text)
        else:
            host, port = line, DEFAULT_BOOTSTRAP_PORT

        if not host:
            raise ValueError(f"line {line_number}: missing host in {raw_line!r}")

        if not 1 <= port <= 65535:
            raise ValueError(
                f"line {line_number}: port out of range in {raw_line!r}"
            )

        nodes.append((host, port))

    return nodes
