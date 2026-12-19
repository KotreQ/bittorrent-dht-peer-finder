import os
import socket
import threading
from collections import deque
from random import randbytes
from typing import Iterable

from .bootstrap_nodes import load_bootstrap_nodes
from .dht_exceptions import KRPCPacketError, KRPCRequestError
from .dht_packets import (
    KRPCErrorPacket,
    KRPCFindNodeQueryPacket,
    KRPCFindNodeResponsePacket,
    KRPCMethodType,
    KRPCPacket,
    KRPCPacketType,
    KRPCPingQueryPacket,
    KRPCPingResponsePacket,
    KRPCQueryPacket,
    KRPCResponsePacket,
)
from .dht_structures import (
    NODE_ID_SIZE,
    AddResult,
    IpAddrPort,
    NodeID,
    NodeInfo,
    RoutingTable,
)
from .utils.request import Request, RequestHandler, TimedRequest

RECEIVE_BUFFER_SIZE = 65536

# loaded from dht_peer_finder/bootstrap_nodes.txt so it can be edited without code
BITTORRENT_BOOTSTRAP_ADDRS = load_bootstrap_nodes()


REQUEST_TIMEOUT = 2

ACTIVE_CHECK_DURATION = 30

CLOSEST_RESPONSE_COUNT = 16

FIND_NODE_RESPONSE_SIZE = 8


DEFAULT_CACHE_PATH = "./.cache/btdht.bin"


class BitTorrentDHTClient:
    def __init__(self):
        self.node_id = NodeID(randbytes(NODE_ID_SIZE))

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("", 0))

        self.routing_table = RoutingTable(self.node_id)

        self.request_handler = RequestHandler()

        threading.Thread(target=self.listener_worker, daemon=True).start()

        # saved nodes are the primary seed: they are known peers, while the
        # bootstrap hostnames may be dead or unreachable from this network
        self.cached_node_count = 0
        saved_nodes: list[NodeInfo] = []
        try:
            saved_nodes = self.import_cache()
        except FileNotFoundError:
            pass
        self.cached_node_count = len(saved_nodes)

        # ping both the hosts from bootstrap_nodes.txt and every saved address;
        # a saved node may be dropped by the routing table because its id no
        # longer fits, but its address is still a valid bootstrap target
        seed_addrs = self._resolve_bootstrap_addrs() + [
            node.ip_addr_port for node in saved_nodes
        ]
        seed_addrs = list(dict.fromkeys(seed_addrs))

        for node_info in self._ping_addrs_nodeids(seed_addrs):
            self.add_node(node_info)

        # purge after importing the cache and seeding the bootstrap nodes
        self.purge_routing_table()

        self.bootstrap()

        # purge once again after bootstrap
        self.purge_routing_table()

        # never overwrite a good cache with an empty table (network failure)
        if len(self.routing_table) > 0:
            self.export_cache()

    def export_cache(self, path: str = DEFAULT_CACHE_PATH):
        if os.path.isdir(path):
            raise IsADirectoryError(path)

        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)

        tmp_path = f"{path}.tmp"

        try:
            with open(tmp_path, "wb") as f:
                f.write(self.routing_table.export_data())
                f.flush()
                os.fsync(f.fileno())

            # atomic replace: a crash cannot leave a half-written cache
            os.replace(tmp_path, path)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def import_cache(self, path: str = DEFAULT_CACHE_PATH) -> list[NodeInfo]:
        with open(path, "rb") as f:
            nodes = NodeInfo.from_compact_list(f.read())

        for node_info in nodes:
            self.routing_table.add_node(node_info)

        return nodes

    def _resolve_bootstrap_addrs(self) -> list[IpAddrPort]:
        addrs: list[IpAddrPort] = []

        for host, port in BITTORRENT_BOOTSTRAP_ADDRS:
            try:
                addrinfos = socket.getaddrinfo(
                    host, port, socket.AF_INET, socket.SOCK_DGRAM
                )
            except OSError:
                continue

            # a hostname can resolve to several A records; some nodes behind it
            # may be dead while others answer, so collect every distinct address
            for *_, sockaddr in addrinfos:
                addrs.append(IpAddrPort(sockaddr[0], port))

        return addrs

    def _ping_addrs_nodeids(self, addrs: Iterable[IpAddrPort]) -> list[NodeInfo]:
        # send every ping first so one 2-second timeout covers the whole batch
        requests = [
            (
                addr,
                self.send_krpc_request(
                    KRPCPingQueryPacket({b"id": self.node_id.node_id}, None),
                    addr,
                ),
            )
            for addr in addrs
        ]

        nodes: list[NodeInfo] = []

        for addr, request in requests:
            request.wait()
            success, response = request.get_result()
            if not success:
                continue

            nodes.append(NodeInfo(NodeID(response.return_values[b"id"]), addr))

        return nodes

    def send_krpc_request(
        self, krpc_packet: KRPCQueryPacket, addr: IpAddrPort
    ) -> Request:
        request = TimedRequest((krpc_packet, addr), REQUEST_TIMEOUT)
        self.request_handler.add_request(request)

        try:
            self.sock.sendto(krpc_packet.to_bencoded(), addr.to_tuple())
        except OSError:
            request.resolve(None, False)

        return request

    def resolve_krpc_query(self, krpc_packet: KRPCQueryPacket, addr: IpAddrPort):
        match krpc_packet.METHOD_TYPE:
            case KRPCMethodType.PING:
                response_packet = KRPCPingResponsePacket(
                    {b"id": self.node_id.node_id}, krpc_packet.transaction_id
                )

            case KRPCMethodType.FIND_NODE:
                target_node_id = NodeID(krpc_packet.arguments[b"target"])
                nodes_info = self.routing_table.get_closest(
                    target_node_id, FIND_NODE_RESPONSE_SIZE
                )
                compact_nodes_info = b"".join(
                    node_info.to_compact() for node_info in nodes_info
                )
                response_packet = KRPCFindNodeResponsePacket(
                    {b"id": self.node_id.node_id, b"nodes": compact_nodes_info},
                    krpc_packet.transaction_id,
                )

            case _:
                # BEP 5: answer unimplemented methods with error 204, not silence
                response_packet = KRPCErrorPacket(
                    204, "Method Unknown", krpc_packet.transaction_id
                )

        self.sock.sendto(response_packet.to_bencoded(), addr.to_tuple())

    def listener_worker(self):
        while True:
            try:
                recv_data, recv_addr = self.sock.recvfrom(RECEIVE_BUFFER_SIZE)
            except OSError:
                continue

            # one bad datagram must never kill discovery for the whole client
            self.handle_datagram(recv_data, IpAddrPort(*recv_addr))

    def handle_datagram(self, recv_data: bytes, recv_addr: IpAddrPort):
        try:
            self._handle_datagram(recv_data, recv_addr)
        except Exception:
            pass

    def _handle_datagram(self, recv_data: bytes, recv_addr: IpAddrPort):
        try:
            recv_krpc_packet = KRPCPacket.from_bencoded(recv_data)
        except KRPCPacketError:
            return

        transaction_requests = self.request_handler.to_dict(
            lambda request: request.input_data[0].transaction_id
        ).get(recv_krpc_packet.transaction_id, [])

        match recv_krpc_packet.PACKET_TYPE:
            case KRPCPacketType.RESPONSE:
                for unresolved_request in transaction_requests:
                    request_packet, request_addr = unresolved_request.input_data

                    if recv_addr == request_addr:
                        try:
                            # check if packet is of valid type
                            required_response_type = KRPCResponsePacket.create_type(
                                request_packet.METHOD_TYPE
                            )
                            recv_krpc_packet = required_response_type.from_bencoded(
                                recv_data
                            )
                            success = True
                        except KRPCPacketError:
                            success = False

                        unresolved_request.resolve(recv_krpc_packet, success)
                        break

            case KRPCPacketType.ERROR:
                for unresolved_request in transaction_requests:
                    request_packet, request_addr = unresolved_request.input_data

                    if recv_addr == request_addr:
                        unresolved_request.resolve(recv_krpc_packet, False)
                        break

            case KRPCPacketType.QUERY:
                self.resolve_krpc_query(recv_krpc_packet, recv_addr)


    def check_nodes_connectivity(
        self, nodes: Iterable[NodeInfo], *, strict_check: bool = False
    ) -> list[bool]:
        is_online: list[bool] = []

        nodes = list(nodes)

        ping_requests = [
            self.send_krpc_request(
                KRPCPingQueryPacket({b"id": self.node_id.node_id}, None),
                node.ip_addr_port,
            )
            if node.get_seen_time_delta() > ACTIVE_CHECK_DURATION or strict_check
            else None
            for node in nodes
        ]

        for node, ping_request in zip(nodes, ping_requests):
            if ping_request is None:
                is_online.append(True)
                continue
            ping_request.wait()
            ping_success, _ = ping_request.get_result()
            if ping_success:
                self.routing_table.mark_seen(node)
            is_online.append(ping_success)

        return is_online

    def add_node(self, node_info: NodeInfo) -> AddResult:
        result = self.routing_table.add_node(node_info)
        if result is not AddResult.FULL:
            return result

        k_bucket_index = self.routing_table.bucket_index(node_info.node_id)
        candidates = self.routing_table.eviction_candidates(k_bucket_index)
        is_online = self.check_nodes_connectivity(candidates, strict_check=True)
        dead_node_ids = [
            node.node_id
            for node, online in zip(candidates, is_online)
            if not online
        ]

        if not dead_node_ids:
            return result  # every node in the bucket answered; the new node is dropped

        self.routing_table.remove_nodes(dead_node_ids)
        return self.routing_table.add_node(node_info)

    def purge_routing_table(self):
        nodes = self.routing_table.get_all_nodes()

        inactive_nodes = []

        for node, is_active in zip(nodes, self.check_nodes_connectivity(nodes)):
            if not is_active:
                inactive_nodes.append(node)

        self.routing_table.remove_nodes(
            node.node_id for node in inactive_nodes
        )

    def get_addr_nodeid(self, addr: IpAddrPort) -> NodeID:
        ping_request = self.send_krpc_request(
            KRPCPingQueryPacket({b"id": self.node_id.node_id}, None),
            addr,
        )

        ping_request.wait()
        ping_success, ping_response = ping_request.get_result()
        if not ping_success:
            raise KRPCRequestError("Ping request failed")

        return NodeID(ping_response.return_values[b"id"])

    def bootstrap(self):
        sent_requests: deque[Request] = deque()

        asked_nodes: set[NodeInfo] = set()
        stale_nodes: set[NodeInfo] = set()

        while True:
            closest_nodes = self.routing_table.get_closest(
                self.node_id, CLOSEST_RESPONSE_COUNT
            )

            nodes_to_ask = list(
                filter(lambda node: node not in asked_nodes, closest_nodes)
            )
            if not nodes_to_ask:
                break

            for request_node in nodes_to_ask:
                request = self.send_krpc_request(
                    KRPCFindNodeQueryPacket(
                        {b"id": self.node_id.node_id, b"target": self.node_id.node_id},
                        None,
                    ),
                    request_node.ip_addr_port,
                )
                sent_requests.append((request_node, request))
                asked_nodes.add(request_node)

            while sent_requests:
                request_node, request = sent_requests.popleft()
                request.wait()

                success, response_packet = request.get_result()
                if not success:
                    stale_nodes.add(request_node)
                    continue

                received_nodes = NodeInfo.from_compact_list(
                    response_packet.return_values[b"nodes"]
                )
                for received_node in received_nodes:
                    self.add_node(received_node)

            self.routing_table.remove_nodes(
                node.node_id for node in stale_nodes
            )
