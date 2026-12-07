#!/usr/bin/env python3
"""Selector176 peer-aware relay wire protocol.

The relay envelope is used only after selector175/174 direct->relay fallback.
Normal/direct Shadowrun UDP packets remain completely untouched.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Final

MAGIC: Final[bytes] = b"SR76"
VERSION: Final[int] = 1
HEADER_STRUCT: Final[struct.Struct] = struct.Struct("!4sBBH8sQQHHIHH")
HEADER_SIZE: Final[int] = HEADER_STRUCT.size  # 44 bytes
MAX_PAYLOAD: Final[int] = 65507 - HEADER_SIZE
BROADCAST_PEER: Final[int] = 0xFFFFFFFFFFFFFFFF
SERVER_PEER: Final[int] = 0

TYPE_HELLO: Final[int] = 1
TYPE_HELLO_ACK: Final[int] = 2
TYPE_DATA: Final[int] = 3
TYPE_GOODBYE: Final[int] = 4
TYPE_PING: Final[int] = 5
TYPE_PONG: Final[int] = 6

FLAG_HOST: Final[int] = 0x0001
FLAG_BROADCAST: Final[int] = 0x0002
FLAG_REBIND: Final[int] = 0x0004


class ProtocolError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Frame:
    msg_type: int
    flags: int
    session_id: bytes
    src_peer: int
    dst_peer: int
    src_port: int
    dst_port: int
    sequence: int
    payload: bytes = b""

    def __post_init__(self) -> None:
        if len(self.session_id) != 8:
            raise ProtocolError("session_id must be exactly 8 bytes (XNKID)")
        if not (0 <= self.src_peer <= 0xFFFFFFFFFFFFFFFF):
            raise ProtocolError("src_peer outside uint64")
        if not (0 <= self.dst_peer <= 0xFFFFFFFFFFFFFFFF):
            raise ProtocolError("dst_peer outside uint64")
        if not (0 <= self.src_port <= 65535 and 0 <= self.dst_port <= 65535):
            raise ProtocolError("logical port outside uint16")
        if not (0 <= self.sequence <= 0xFFFFFFFF):
            raise ProtocolError("sequence outside uint32")
        if len(self.payload) > MAX_PAYLOAD:
            raise ProtocolError(f"payload too large: {len(self.payload)} > {MAX_PAYLOAD}")

    def encode(self) -> bytes:
        header = HEADER_STRUCT.pack(
            MAGIC,
            VERSION,
            self.msg_type,
            self.flags,
            self.session_id,
            self.src_peer,
            self.dst_peer,
            self.src_port,
            self.dst_port,
            self.sequence,
            len(self.payload),
            0,
        )
        return header + self.payload

    @classmethod
    def decode(cls, packet: bytes) -> "Frame":
        if len(packet) < HEADER_SIZE:
            raise ProtocolError("short selector176 frame")
        (magic, version, msg_type, flags, sid, src, dst, src_port,
         dst_port, sequence, payload_len, reserved) = HEADER_STRUCT.unpack_from(packet)
        if magic != MAGIC:
            raise ProtocolError("not a selector176 frame")
        if version != VERSION:
            raise ProtocolError(f"unsupported selector176 version {version}")
        if reserved != 0:
            raise ProtocolError("reserved field must be zero")
        actual = len(packet) - HEADER_SIZE
        if payload_len != actual:
            raise ProtocolError(f"payload length mismatch header={payload_len} actual={actual}")
        return cls(msg_type, flags, sid, src, dst, src_port, dst_port,
                   sequence, packet[HEADER_SIZE:])


def is_sr176(packet: bytes) -> bool:
    return len(packet) >= 4 and packet[:4] == MAGIC


def sid_hex(sid: bytes) -> str:
    return sid.hex().upper()


def peer_hex(peer_id: int) -> str:
    return f"{peer_id:016X}"
