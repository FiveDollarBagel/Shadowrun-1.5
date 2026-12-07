#!/usr/bin/env python3
import argparse
# lineage compatibility: selector199.12 package: dedicated native occupancy + configured-capacity pin + native locator XNKID/XNKEY fidelity
import socket
import struct
import time

from mesh_relay_176 import MeshRelay176

REQ_MAGIC = 0x31445253  # SRD1
RSP_MAGIC = 0x32445253  # SRD2
VERSION = 2
OP_REGISTER = 1
OP_QUERY = 2
OP_UNREGISTER = 3
OP_PUNCH = 4

PUNCH_MAGIC = 0x31505253  # SRP1
PUNCH_VERSION = 2
PUNCH_OP_CMD = 1
PUNCH_OP_PROBE = 2
PUNCH_OP_ACK = 3
PUNCH_OP_PRIME = 4
PUNCH_BYTES = 32

RSPF_RELAY_AVAILABLE = 0x00000001
PACKET_BYTES = 224
RECORD_BYTES = 192
MAX_MATCHES = 16
MATCH_TTL_SECONDS = 60.0
CLIENT_TTL_SECONDS = 60.0
STATS_INTERVAL = 5.0



def u32(buf, off):
    return struct.unpack_from('<I', buf, off)[0]


def u64(buf, off):
    return struct.unpack_from('<Q', buf, off)[0]


def ip_to_raw_dword(ip):
    return struct.unpack('<I', socket.inet_aton(ip))[0]


def raw_dword_to_ip(v):
    return socket.inet_ntoa(struct.pack('<I', v))


def net_word(port):
    return socket.htons(port) & 0xFFFF


def decode_name(data):
    return data.split(b'\0', 1)[0].decode('utf-8', 'replace') or 'Shadowrun Match'


def choose_public_endpoint(info, source):
    advertised_ip_raw = struct.unpack_from('<I', info, 12)[0]
    advertised_port_net = struct.unpack_from('<H', info, 16)[0]
    advertised_ip = raw_dword_to_ip(advertised_ip_raw)
    source_ip, source_port = source
    if advertised_ip not in ('0.0.0.0', '127.0.0.1'):
        ip = advertised_ip
        port = socket.ntohs(advertised_port_net) if advertised_port_net else source_port
    else:
        ip = source_ip
        port = source_port
    return ip, port


def main():
    ap = argparse.ArgumentParser(description='Shadowrun direct-first directory with automatic UDP relay fallback')
    ap.add_argument('--bind', default='0.0.0.0')
    ap.add_argument('--port', type=int, default=3075)
    ap.add_argument('--public-ip', required=True, help='Public IPv4 used to reach this directory/relay')
    ap.add_argument('--verbose-packets', action='store_true', help='Print every relayed gameplay datagram')
    ap.add_argument('--match-ttl', type=float, default=MATCH_TTL_SECONDS,
                    help='Seconds before any advertised match expires without a heartbeat/register (default: 60)')
    args = ap.parse_args()

    relay_ip = args.public_ip
    relay_port = args.port

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    print(f'Shadowrun directory listening on UDP {args.bind}:{args.port}', flush=True)
    print(f'Direct-first mode; automatic relay fallback available at {relay_ip}:{relay_port}', flush=True)
    print('selector199.14 package + HOST16 TTL3 + STATE1-FIX1: logging-only join-state observer; transport behavior unchanged', flush=True)
    print(f'STATE1-FIX1: match TTL={max(5.0, float(args.match_ttl)):.1f}s mesh-peer TTL=45.0s raw-relay-client TTL={CLIENT_TTL_SECONDS:.1f}s; logs state before each punch', flush=True)

    mesh176 = MeshRelay176(
        lambda packet, endpoint: sock.sendto(packet, endpoint),
        log=lambda msg: print(msg, flush=True),
        send_hello_ack=False,
    )

    matches = {}
    relay_clients = {}
    stats = {}
    last_stats = time.monotonic()

    def stat_for(sid):
        return stats.setdefault(sid, {
            'c2h_pkts': 0, 'c2h_bytes': 0,
            'h2c_pkts': 0, 'h2c_bytes': 0,
            'last_c2h_pkts': 0, 'last_h2c_pkts': 0,
        })

    def match_ttl(match):
        # HOST16 TTL3: every advertised match uses the same renewable lease.
        # HOST16 renews player-host and dedicated advertisements every 10 seconds.
        # A 60 second default tolerates several missed heartbeats / short network
        # interruptions while still removing crashed or unreachable listings quickly.
        return max(5.0, float(args.match_ttl))

    def log_join_state(sid, now, requester):
        # STATE1: observation only. Snapshot retained mesh/raw-relay client state
        # immediately before arming a new punch request. No entries are modified.
        sess = mesh176.sessions.get(sid)
        peers = []
        if sess is not None:
            for pid, peer in sess.peers.items():
                peers.append(
                    f"{pid:016X}:{'H' if peer.is_host else 'C'}@"
                    f"{peer.endpoint[0]}:{peer.endpoint[1]} age={max(0.0, now-peer.last_seen):.1f}s"
                )
        raw = []
        for caddr, ent in relay_clients.items():
            if ent.get('sid') == sid:
                raw.append(
                    f"{caddr[0]}:{caddr[1]} age={max(0.0, now-ent['last_seen']):.1f}s"
                )
        print(
            f"STATE1 BEFORE_PUNCH requester={requester[0]}:{requester[1]} "
            f"sid={sid.hex().upper()} mesh_peers={len(peers)} "
            f"raw_clients={len(raw)} peers=[{' | '.join(peers)}] raw=[{' | '.join(raw)}]",
            flush=True,
        )

    def drop_expired(now):
        for sid in list(matches):
            age = now - matches[sid]['last_seen']
            ttl = match_ttl(matches[sid])
            if age > ttl:
                old = matches.pop(sid)
                print(f"expired {old['name']} {sid.hex().upper()} age={age:.1f}s ttl={ttl:.1f}s flags=0x{old.get('flags',0):08X}", flush=True)
                for caddr in list(relay_clients):
                    if relay_clients[caddr]['sid'] == sid:
                        relay_clients.pop(caddr, None)
                stats.pop(sid, None)
                mesh176.set_host_route_override(sid, None)
        for caddr in list(relay_clients):
            if now - relay_clients[caddr]['last_seen'] > CLIENT_TTL_SECONDS:
                ent = relay_clients.pop(caddr)
                print(f"relay client expired {caddr[0]}:{caddr[1]} sid={ent['sid'].hex().upper()}", flush=True)

    def report_stats(now):
        nonlocal last_stats
        if now - last_stats < STATS_INTERVAL:
            return
        last_stats = now
        for sid, st in stats.items():
            if st['c2h_pkts'] == st['last_c2h_pkts'] and st['h2c_pkts'] == st['last_h2c_pkts']:
                continue
            print(
                f"relay stats sid={sid.hex().upper()} "
                f"C->H {st['c2h_pkts']} pkt/{st['c2h_bytes']} B, "
                f"H->C {st['h2c_pkts']} pkt/{st['h2c_bytes']} B",
                flush=True,
            )
            st['last_c2h_pkts'] = st['c2h_pkts']
            st['last_h2c_pkts'] = st['h2c_pkts']

    def match_for_host_source(addr):
        found = [(sid, m) for sid, m in matches.items() if m['source'] == addr]
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            # One Shadowrun game socket should normally own one active LIVE match.
            # Pick the freshest if a stale duplicate registration remains.
            return max(found, key=lambda kv: kv[1]['last_seen'])
        return None, None

    while True:
        data, addr = sock.recvfrom(65535)
        now = time.monotonic()
        drop_expired(now)
        report_stats(now)
        # selector198.3: a registered match is authoritative proof that its host
        # endpoint is still alive.  Preserve that host's SR76 identity across
        # long browser refresh/rejoin gaps; clients still use the normal 45 s TTL.
        for sid, match in matches.items():
            mesh176.keep_registered_host_alive(sid, match['source'], now)
        mesh176.expire()

        # selector178: SR76 gameplay/HELLO traffic itself proves that a known
        # hosted match is still alive. Refresh its directory lifetime before
        # the mesh engine consumes the frame. This prevents an active lobby or
        # match from disappearing merely because XSessionModify has been quiet.
        if len(data) >= 16 and data[:4] == b"SR76":
            mesh_sid = bytes(data[8:16])
            live_match = matches.get(mesh_sid)
            if live_match is not None:
                live_match['last_seen'] = now

        # selector176/178 frames are self-identifying and are consumed before
        # the selector175 directory/punch/raw-relay compatibility paths below.
        if mesh176.handle_datagram(data, addr):
            continue

        if len(data) >= 16 and u32(data, 0) == REQ_MAGIC and u32(data, 8) == VERSION:
            op = u32(data, 4)

            if op in (OP_REGISTER, OP_UNREGISTER):
                if len(data) < 128:
                    continue
                flags = u32(data, 12)
                owner_tag = u32(data, 16)
                max_public = u32(data, 20)
                max_private = u32(data, 24)
                nonce = u64(data, 28)
                info = bytes(data[36:96])
                name = decode_name(data[96:128])
                map_name = decode_name(data[128:160]) if len(data) >= 160 else 'Unknown'
                game_type = decode_name(data[176:200]) if len(data) >= 200 else 'Online Match'
                dedicated_meta = bytes(data[160:176]) if len(data) >= 176 else (b'\0' * 16)
                # selector199.12: dedicated hosts publish the title's native
                # XLocator filled-slot count in the formerly unused packet tail.
                # FIL1 distinguishes an authoritative zero from an older packet.
                native_fill_valid = len(data) >= 212 and u32(data, 208) == 0x314C4946
                native_filled_public = u32(data, 200) if native_fill_valid else 0
                native_filled_private = u32(data, 204) if native_fill_valid else 0
                # selector199.14: LAN1 carries the game host's actual LAN route.
                # Use it only when host and directory advertise the same public IP;
                # a central Internet directory must never try to route to RFC1918.
                lan_hint_valid = len(data) >= 222 and u32(data, 212) == 0x314E414C
                lan_hint_ip = raw_dword_to_ip(u32(data, 216)) if lan_hint_valid else None
                lan_hint_port_word = struct.unpack_from('<H', data, 220)[0] if lan_hint_valid else 0
                lan_hint_port = socket.ntohs(lan_hint_port_word) if lan_hint_port_word else 0
                sid = info[:8]

                if op == OP_UNREGISTER:
                    old = matches.pop(sid, None)
                    if old:
                        print(f"unregister {old['name']} {sid.hex().upper()}", flush=True)
                    for caddr in list(relay_clients):
                        if relay_clients[caddr]['sid'] == sid:
                            relay_clients.pop(caddr, None)
                    stats.pop(sid, None)
                    mesh176.set_host_route_override(sid, None)
                    continue

                public_ip, public_port = choose_public_endpoint(info, addr)
                prior = matches.get(sid)
                same_wan_lan_route = (
                    bool(flags & 0x80000000) and lan_hint_valid and lan_hint_ip and lan_hint_port and
                    public_ip == relay_ip and lan_hint_ip.startswith(('10.', '192.168.', '172.16.', '172.17.', '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.'))
                )
                relay_source = (lan_hint_ip, lan_hint_port) if same_wan_lan_route else addr
                mesh176.set_host_route_override(sid, relay_source if same_wan_lan_route else None)
                matches[sid] = {
                    'flags': flags,
                    'owner_tag': owner_tag,
                    'max_public': max_public,
                    'max_private': max_private,
                    'nonce': nonce,
                    'info': info,
                    'name': name,
                    'map_name': map_name,
                    'game_type': game_type,
                    'dedicated_meta': dedicated_meta,
                    'native_fill_valid': native_fill_valid,
                    'native_filled_public': native_filled_public,
                    'native_filled_private': native_filled_private,
                    'ip': public_ip,
                    'port': public_port,
                    'last_seen': now,
                    'source': addr,
                    'relay_source': relay_source,
                    'lan_hint': (lan_hint_ip, lan_hint_port) if lan_hint_valid else None,
                }
                changed = (
                    not prior or prior.get('source') != addr or
                    prior.get('ip') != public_ip or prior.get('port') != public_port or
                    prior.get('relay_source') != relay_source
                )
                if changed:
                    native_fill_text = (f" nativefill={native_filled_public}/{native_filled_private}"
                                        if native_fill_valid and (flags & 0x80000000) else "")
                    print(
                        f"register {name!r} sid={sid.hex().upper()} flags=0x{flags:08X} "
                        f"direct={public_ip}:{public_port} relay={relay_ip}:{relay_port} "
                        f"host-socket={addr[0]}:{addr[1]} host-route={relay_source[0]}:{relay_source[1]} "
                        f"slots={max_public}/{max_private}{native_fill_text} map={map_name!r} type={game_type!r}",
                        flush=True,
                    )
                continue

            if op == OP_PUNCH:
                if len(data) < 32:
                    continue
                requester_tag = u32(data, 12)
                target_sid = bytes(data[16:24])
                match = matches.get(target_sid)
                if not match:
                    print(f"punch/relay request from {addr[0]}:{addr[1]} for unknown sid={target_sid.hex().upper()}", flush=True)
                    continue

                # STATE1 observation point: record all retained session/client state
                # before this request can refresh or replace any relay entry.
                log_join_state(target_sid, now, addr)

                # The OP_PUNCH is sent from Shadowrun's actual game socket, so
                # this address is also exactly what relay fallback needs later.
                previous = relay_clients.get(addr)
                relay_clients[addr] = {'sid': target_sid, 'last_seen': now, 'tag': requester_tag}
                if not previous or previous.get('sid') != target_sid:
                    print(
                        f"relay armed client={addr[0]}:{addr[1]} sid={target_sid.hex().upper()} "
                        f"host-socket={match['source'][0]}:{match['source'][1]} "
                        f"host-route={match.get('relay_source', match['source'])[0]}:{match.get('relay_source', match['source'])[1]}",
                        flush=True,
                    )

                # Direct attempt still gets selector170's bilateral punch command.
                cmd = bytearray(PUNCH_BYTES)
                struct.pack_into('<III', cmd, 0, PUNCH_MAGIC, PUNCH_VERSION, PUNCH_OP_CMD)
                struct.pack_into('<I', cmd, 12, ip_to_raw_dword(addr[0]))
                struct.pack_into('<I', cmd, 16, net_word(addr[1]))
                cmd[20:28] = target_sid
                struct.pack_into('<I', cmd, 28, requester_tag)
                try:
                    sock.sendto(cmd, match.get('relay_source', match['source']))
                except OSError as e:
                    print(f"punch command send failed: {e}", flush=True)
                continue

            if op == OP_QUERY:
                active = sorted(matches.items(), key=lambda kv: kv[1]['last_seen'], reverse=True)[:MAX_MATCHES]
                out = bytearray(struct.pack('<IIII', RSP_MAGIC, VERSION, len(active), RSPF_RELAY_AVAILABLE))
                for sid, m in active:
                    # Return the real direct/STUN endpoint first. selector174
                    # knows the same directory endpoint can be used as relay if
                    # the direct handshake gets no response.
                    ip_raw = ip_to_raw_dword(m['ip'])
                    port_net = net_word(m['port'])
                    name = m['name'].encode('utf-8', 'replace')[:19]
                    name = name + b'\0' * (20 - len(name))
                    rec = bytearray(RECORD_BYTES)
                    struct.pack_into('<IIIII', rec, 0,
                                     m['flags'], m['max_public'], m['max_private'], ip_raw, port_net)
                    rec[20:80] = m['info']
                    struct.pack_into('<Q', rec, 80, m['nonce'])
                    struct.pack_into('<I', rec, 88, m['owner_tag'])
                    rec[92:112] = name
                    mesh_sess = mesh176.sessions.get(sid)
                    # selector199.2: dedicated servers are directory-advertised hosts
                    # without a local player occupying a slot. Private hosts retain
                    # the historical minimum of one (the hosting player).
                    if m['flags'] & 0x80000000:
                        # selector199.12: prefer the dedicated title's own XLocator
                        # occupancy so browser count follows native join/leave updates
                        # instead of waiting for the SR76 peer timeout.
                        if m.get('native_fill_valid'):
                            filled_public = m.get('native_filled_public', 0)
                        else:
                            # Compatibility fallback for older dedicated hosts.
                            filled_public = (sum(1 for peer in mesh_sess.peers.values() if not peer.is_host)
                                             if mesh_sess is not None else 0)
                    else:
                        filled_public = max(1, len(mesh_sess.peers)) if mesh_sess is not None else 1
                    filled_public = min(filled_public, m['max_public']) if m['max_public'] else filled_public
                    struct.pack_into('<II', rec, 112, filled_public, 0)
                    map_b = m.get('map_name', 'Unknown').encode('utf-8', 'replace')[:31]
                    type_b = m.get('game_type', 'Online Match').encode('utf-8', 'replace')[:23]
                    rec[120:152] = map_b + b'\0' * (32 - len(map_b))
                    if m['flags'] & 0x80000000:
                        rec[152:168] = m.get('dedicated_meta', b'\0' * 16)[:16]
                    rec[168:192] = type_b + b'\0' * (24 - len(type_b))
                    out += rec
                sock.sendto(out, addr)
                print(f'query from {addr[0]}:{addr[1]} -> {len(active)} match(es) direct-first + relay-fallback', flush=True)
                continue

        # Consume selector170/171/172 control packets sent to the relay endpoint.
        if len(data) >= 12 and u32(data, 0) == PUNCH_MAGIC and u32(data, 4) == PUNCH_VERSION:
            op = u32(data, 8)
            ent = relay_clients.get(addr)
            if ent:
                ent['last_seen'] = now
            if args.verbose_packets:
                opname = {PUNCH_OP_CMD: 'CMD', PUNCH_OP_PROBE: 'PROBE', PUNCH_OP_ACK: 'ACK', PUNCH_OP_PRIME: 'PRIME'}.get(op, str(op))
                print(f"relay control {opname} from {addr[0]}:{addr[1]}", flush=True)
            continue

        # Raw fallback transport: remote client -> local/registered host.
        cent = relay_clients.get(addr)
        if cent:
            m = matches.get(cent['sid'])
            if not m:
                continue
            cent['last_seen'] = now
            try:
                sock.sendto(data, m.get('relay_source', m['source']))
                st = stat_for(cent['sid'])
                st['c2h_pkts'] += 1
                st['c2h_bytes'] += len(data)
                if args.verbose_packets:
                    print(f"relay C->H {addr[0]}:{addr[1]} -> {m.get('relay_source', m['source'])[0]}:{m.get('relay_source', m['source'])[1]} bytes={len(data)}", flush=True)
            except OSError as e:
                print(f"relay C->H send failed: {e}", flush=True)
            continue

        # Registered host -> its armed relay client(s). Current selector174
        # validation target is one remote relay client per match; multi-client
        # targeted multiplexing is the next transport milestone.
        sid, hm = match_for_host_source(addr)
        if hm:
            targets = [caddr for caddr, ent in relay_clients.items() if ent['sid'] == sid]
            if targets:
                for caddr in targets:
                    try:
                        sock.sendto(data, caddr)
                    except OSError as e:
                        print(f"relay H->C send failed to {caddr[0]}:{caddr[1]}: {e}", flush=True)
                st = stat_for(sid)
                st['h2c_pkts'] += 1
                st['h2c_bytes'] += len(data) * len(targets)
                if args.verbose_packets:
                    print(f"relay H->C {addr[0]}:{addr[1]} -> {len(targets)} client(s) bytes={len(data)}", flush=True)
            continue

        if args.verbose_packets:
            print(f"relay unknown from {addr[0]}:{addr[1]} bytes={len(data)} head={data[:8].hex()}", flush=True)


if __name__ == '__main__':
    main()
