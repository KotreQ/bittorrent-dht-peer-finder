import sys
from pathlib import Path

from . import (
    BITTORRENT_BOOTSTRAP_ADDRS,
    DEFAULT_CACHE_PATH,
    BitTorrentDHTClient,
)


def main() -> int:
    print("Bootstrap nodes:")
    for host, port in BITTORRENT_BOOTSTRAP_ADDRS:
        print(f"  {host}:{port}")

    try:
        client = BitTorrentDHTClient()
    except Exception as error:
        print(f"bootstrap failed: {type(error).__name__}: {error}")
        return 1

    cached_node_count = getattr(client, "cached_node_count", 0)
    if cached_node_count:
        print(f"saved nodes loaded before bootstrap: {cached_node_count}")

    nodes = client.routing_table.get_all_nodes()
    print(
        f"routing table: {len(nodes)} nodes in "
        f"{len(client.routing_table.k_buckets)} buckets"
    )

    if not nodes:
        print("no nodes learned: all bootstrap attempts failed or were unreachable")
        return 1

    print("closest nodes to our id:")
    for node in client.routing_table.get_closest(client.node_id, 5):
        print(f"  {node.ip_addr_port}  {node.node_id!r}")

    cache_path = Path(DEFAULT_CACHE_PATH)
    if cache_path.exists():
        print(f"cache: {cache_path} ({cache_path.stat().st_size} bytes)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
