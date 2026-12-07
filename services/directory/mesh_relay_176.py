#!/usr/bin/env python3
"""Selector176 peer-aware mesh relay.

This is designed to be embedded into the existing Shadowrun directory_server.py:
call MeshRelay176.handle_datagram() first for datagrams whose first four bytes are
b"SR76". If it returns True, the mesh engine consumed the packet. All other
legacy directory / relay packets continue through the existing selector175 path.

It can also run standalone for protocol testing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import argparse
import socket
import threading
import time
from typing import Callable, Dict, Iterable, Optional, Tuple

from sr176_protocol import (
    BROADCAST_PEER,
    FLAG_BROADCAST,
    FLAG_HOST,
    FLAG_REBIND,
    Frame,
    ProtocolError,
    SERVER_PEER,
    TYPE_DATA,
    TYPE_GOODBYE,
    TYPE_HELLO,
    TYPE_HELLO_ACK,
    TYPE_PING,
    TYPE_PONG,
    is_sr176,
    peer_hex,
    sid_hex,
)

Endpoint = Tuple[str, int]
SendFn = Callable[[bytes, Endpoint], None]
LogFn = Callable[[str], None]


@dataclass(slots=True)
class Peer:
    peer_id: int
    endpoint: Endpoint
    logical_port: int
    is_host: bool
    last_seen: float
    hello_sequence: int


@dataclass(slots=True)
class Session:
    session_id: bytes
    peers: Dict[int, Peer] = field(default_factory=dict)
    last_seen: float = 0.0


class MeshRelay176:
    """Stateful peer-aware relay router.

    Security model for selector176 is intentionally minimal and compatible with
    the existing unauthenticated directory service: DATA is accepted only from
    the exact UDP endpoint that most recently HELLO-registered that peer in that
    XNKID. NAT rebinding requires another HELLO from the new endpoint. This is
    anti-confusion / anti-spoofing, not cryptographic authentication.
    """

    def __init__(self, send: SendFn, log: LogFn = print,
                 peer_timeout: float = 45.0, session_timeout: float = 120.0,
                 clock: Callable[[], float] = time.monotonic,
                 send_hello_ack: bool = True) -> None:
        self.send = send
        self.log = log
        self.peer_timeout = peer_timeout
        self.session_timeout = session_timeout
        self.clock = clock
        self.send_hello_ack = send_hello_ack
        self.sessions: Dict[bytes, Session] = {}
        # selector199.14: optional same-WAN LAN route for the authoritative host.
        # This changes only where relay packets are physically sent; the host's
        # observed endpoint remains authoritative for source validation/rebinding.
        self.host_route_overrides: Dict[bytes, Endpoint] = {}
        self._lock = threading.RLock()
        # RLQ1 periodic traffic summaries
        self._rlq1_start = None
        self._rlq1_counts = {}
        self.log("RLQ1 READY interval_s=10 max_session_buckets=65")

    def _session(self, sid: bytes, now: float) -> Session:
        sess = self.sessions.get(sid)
        if sess is None:
            sess = Session(sid, last_seen=now)
            self.sessions[sid] = sess
        sess.last_seen = now
        return sess

    def _ack(self, frame: Frame, endpoint: Endpoint, now: float) -> None:
        ack = Frame(
            TYPE_HELLO_ACK,
            0,
            frame.session_id,
            SERVER_PEER,
            frame.src_peer,
            0,
            frame.src_port,
            frame.sequence,
            b"",
        )
        self.send(ack.encode(), endpoint)

    def _pong(self, frame: Frame, endpoint: Endpoint) -> None:
        pong = Frame(
            TYPE_PONG, 0, frame.session_id, SERVER_PEER, frame.src_peer,
            0, frame.src_port, frame.sequence, b""
        )
        self.send(pong.encode(), endpoint)

    def _handle_hello(self, frame: Frame, endpoint: Endpoint, now: float) -> None:
        if frame.src_peer in (SERVER_PEER, BROADCAST_PEER):
            self.log(f"mesh176 DROP HELLO reserved peer={peer_hex(frame.src_peer)} from={endpoint[0]}:{endpoint[1]}")
            return
        sess = self._session(frame.session_id, now)
        old = sess.peers.get(frame.src_peer)
        is_host = bool(frame.flags & FLAG_HOST)
        # selector190: current game clients do not set FLAG_HOST in SR76 HELLO.
        # The first peer in a match session is inferred as host, and that role must
        # survive ordinary HELLO refreshes/rebinds.  selector188 accidentally
        # demoted the inferred host on its next unflagged HELLO, allowing another
        # peer to be promoted mid-session and corrupting hub fanout topology.
        if old is not None and old.is_host:
            is_host = True
        elif not is_host and not any(p.is_host for p in sess.peers.values()):
            is_host = True
            self.log(
                f"mesh190 HOST_INFER sid={sid_hex(frame.session_id)} "
                f"peer={peer_hex(frame.src_peer)} endpoint={endpoint[0]}:{endpoint[1]}"
            )
        rebinding = old is not None and old.endpoint != endpoint
        sess.peers[frame.src_peer] = Peer(
            frame.src_peer, endpoint, frame.src_port, is_host, now, frame.sequence
        )
        verb = "REBIND" if rebinding else ("REFRESH" if old else "HELLO")
        self.log(
            f"mesh176 {verb} sid={sid_hex(frame.session_id)} "
            f"peer={peer_hex(frame.src_peer)} role={'host' if is_host else 'peer'} "
            f"endpoint={endpoint[0]}:{endpoint[1]} logical={frame.src_port}"
        )
        if self.send_hello_ack:
            self._ack(frame, endpoint, now)

    def _source_peer(self, frame: Frame, endpoint: Endpoint, now: float) -> Optional[Peer]:
        sess = self.sessions.get(frame.session_id)
        if sess is None:
            self.log(f"mesh176 DROP no-session sid={sid_hex(frame.session_id)} src={peer_hex(frame.src_peer)}")
            return None
        peer = sess.peers.get(frame.src_peer)
        if peer is None:
            self.log(f"mesh176 DROP unprimed src={peer_hex(frame.src_peer)} sid={sid_hex(frame.session_id)}")
            return None
        if peer.endpoint != endpoint:
            self.log(
                f"mesh176 DROP endpoint-mismatch src={peer_hex(frame.src_peer)} "
                f"registered={peer.endpoint[0]}:{peer.endpoint[1]} got={endpoint[0]}:{endpoint[1]}"
            )
            return None
        peer.last_seen = now
        sess.last_seen = now
        return peer

    def _handle_data(self, frame: Frame, endpoint: Endpoint, now: float) -> None:
        source = self._source_peer(frame, endpoint, now)
        if source is None:
            return
        sess = self.sessions[frame.session_id]

        broadcast = frame.dst_peer == BROADCAST_PEER or bool(frame.flags & FLAG_BROADCAST)
        if broadcast:
            targets = [p for pid, p in sess.peers.items() if pid != frame.src_peer]
            for target in targets:
                self.send(frame.encode(), target.endpoint)
            self._rlq1_record(frame.session_id, len(frame.payload), len(targets), True, now)
            return

        target = sess.peers.get(frame.dst_peer)
        if target is None:
            self.log(
                f"mesh176 DROP unknown-dst sid={sid_hex(frame.session_id)} "
                f"src={peer_hex(frame.src_peer)} dst={peer_hex(frame.dst_peer)} bytes={len(frame.payload)}"
            )
            return
        if target.peer_id == source.peer_id:
            self.log(f"mesh176 DROP self-route peer={peer_hex(source.peer_id)}")
            return

        # selector197: targeted mesh only.  The selector194+ clients now maintain
        # distinct per-peer virtual identities and emit explicit SR76 DATA to the
        # intended remote peer.  Do not mirror client->host traffic to other peers:
        # those copies carry host-specific connection payloads/nonces and can poison
        # the other client's conduit when presented under the sender's peer identity.
        route_endpoint = self.host_route_overrides.get(frame.session_id) if target.is_host else None
        if route_endpoint is None:
            route_endpoint = target.endpoint
        self.send(frame.encode(), route_endpoint)
        self._rlq1_record(frame.session_id, len(frame.payload), 1, False, now)

    def _handle_goodbye(self, frame: Frame, endpoint: Endpoint, now: float) -> None:
        peer = self._source_peer(frame, endpoint, now)
        if peer is None:
            return
        sess = self.sessions.get(frame.session_id)
        if sess is None:
            return
        sess.peers.pop(frame.src_peer, None)
        self.log(f"mesh176 GOODBYE sid={sid_hex(frame.session_id)} peer={peer_hex(frame.src_peer)}")
        if not sess.peers:
            self.sessions.pop(frame.session_id, None)

    def handle_datagram(self, packet: bytes, endpoint: Endpoint) -> bool:
        """Return True if packet belongs to selector176 and was consumed."""
        if not is_sr176(packet):
            return False
        try:
            frame = Frame.decode(packet)
        except ProtocolError as exc:
            self.log(f"mesh176 DROP malformed from={endpoint[0]}:{endpoint[1]} reason={exc}")
            return True
        now = self.clock()
        with self._lock:
            if frame.msg_type == TYPE_HELLO:
                self._handle_hello(frame, endpoint, now)
            elif frame.msg_type == TYPE_DATA:
                self._handle_data(frame, endpoint, now)
            elif frame.msg_type == TYPE_GOODBYE:
                self._handle_goodbye(frame, endpoint, now)
            elif frame.msg_type == TYPE_PING:
                source = self._source_peer(frame, endpoint, now)
                if source is not None:
                    self._pong(frame, endpoint)
            elif frame.msg_type in (TYPE_HELLO_ACK, TYPE_PONG):
                self.log(f"mesh176 DROP client-only type={frame.msg_type} from={endpoint[0]}:{endpoint[1]}")
            else:
                self.log(f"mesh176 DROP unknown-type={frame.msg_type} from={endpoint[0]}:{endpoint[1]}")
        return True


    def set_host_route_override(self, session_id: bytes, endpoint: Optional[Endpoint]) -> None:
        """Override only the physical destination used when routing DATA to host.

        selector199.14 uses this when directory and host share a public NAT and
        the host explicitly publishes its LAN route. Source validation continues
        to use the host's observed HELLO endpoint, so NAT rebinding semantics are
        unchanged.
        """
        with self._lock:
            if endpoint is None:
                self.host_route_overrides.pop(session_id, None)
            else:
                self.host_route_overrides[session_id] = endpoint

    def keep_registered_host_alive(self, session_id: bytes, endpoint: Endpoint, now: Optional[float] = None) -> bool:
        """Keep the authoritative host peer alive while its directory match is registered.

        selector198.3: browser refresh/rejoin can leave a lobby idle for longer than
        the mesh peer timeout.  The directory registration is still authoritative
        for the host endpoint, so expiring that host peer makes a reconnecting
        client get inferred as the host and all host-bound DATA becomes unknown-dst.
        Pin only the already-inferred host whose endpoint matches the registered
        match source; ordinary clients still expire normally.
        """
        if now is None:
            now = self.clock()
        with self._lock:
            sess = self.sessions.get(session_id)
            if sess is None:
                return False
            for peer in sess.peers.values():
                if peer.is_host and peer.endpoint == endpoint:
                    peer.last_seen = now
                    sess.last_seen = now
                    return True
        return False

    def expire(self) -> None:
        now = self.clock()
        with self._lock:
            self._rlq1_flush(now)
            for sid, sess in list(self.sessions.items()):
                for peer_id, peer in list(sess.peers.items()):
                    if now - peer.last_seen > self.peer_timeout:
                        sess.peers.pop(peer_id, None)
                        self.log(f"mesh176 EXPIRE sid={sid_hex(sid)} peer={peer_hex(peer_id)}")
                if not sess.peers or now - sess.last_seen > self.session_timeout:
                    self.sessions.pop(sid, None)
                    self.host_route_overrides.pop(sid, None)

    def _rlq1_record(self, sid, payload_bytes, targets, broadcast, now):
        # Called under the existing relay lock after successful sends.
        self._rlq1_flush(now)
        if self._rlq1_start is None:
            self._rlq1_start = now
        key = sid if sid in self._rlq1_counts or len(self._rlq1_counts) < 64 else None
        counts = self._rlq1_counts.get(key)
        if counts is None:
            counts = [0, 0, 0, 0]
            self._rlq1_counts[key] = counts
        counts[1 if broadcast else 0] += 1
        counts[2] += targets
        counts[3] += payload_bytes * targets

    def _rlq1_flush(self, now):
        start = self._rlq1_start
        if start is None or now - start < 10.0:
            return
        counts = self._rlq1_counts
        self._rlq1_counts = {}
        self._rlq1_start = None
        elapsed_ms = max(1, round((now - start) * 1000))
        for sid, values in counts.items():
            label = sid_hex(sid) if sid is not None else "overflow"
            self.log(
                f"RLQ1 TRAFFIC sid={label} elapsed_ms={elapsed_ms} "
                f"unicast_packets={values[0]} broadcast_packets={values[1]} "
                f"forwarded_datagrams={values[2]} forwarded_payload_bytes={values[3]}"
            )

    def snapshot(self) -> dict:
        with self._lock:
            return {
                sid_hex(sid): {
                    peer_hex(pid): {
                        "endpoint": p.endpoint,
                        "logical_port": p.logical_port,
                        "host": p.is_host,
                    }
                    for pid, p in sess.peers.items()
                }
                for sid, sess in self.sessions.items()
            }


def run_standalone(bind_ip: str, port: int, peer_timeout: float) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((bind_ip, port))
    sock.settimeout(1.0)

    def send(packet: bytes, endpoint: Endpoint) -> None:
        sock.sendto(packet, endpoint)

    relay = MeshRelay176(send, peer_timeout=peer_timeout)
    print(f"Shadowrun selector176 mesh relay listening on UDP {bind_ip}:{port}")
    print("Standalone mode accepts SR76 mesh frames only; embed the class into directory_server.py for mixed directory + relay service.")
    try:
        while True:
            try:
                packet, endpoint = sock.recvfrom(65535)
            except socket.timeout:
                relay.expire()
                continue
            relay.handle_datagram(packet, endpoint)
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Selector176 peer-aware Shadowrun UDP mesh relay")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=3075)
    ap.add_argument("--peer-timeout", type=float, default=45.0)
    args = ap.parse_args()
    run_standalone(args.bind, args.port, args.peer_timeout)


if __name__ == "__main__":
    main()
