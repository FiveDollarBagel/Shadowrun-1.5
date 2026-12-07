/* CI20: passive dedicated-host diagnostics. No probes or route changes.
 * Retail 63C780 returns GameManager+CA8 (host machine); 65BEF3 assigns
 * Machine+B04 (transport), whose +50 points back to that machine.
 * 63A100/66C730 copy the host-order virtual IPv4 into transport+158.
 * 66FD04..25 removes remote processing time then HALVES the round trip.
 * +1758 is the game's filtered half RTT; display twice that value.
 * +1748 is the local receive time, using timeGetTime (6325A0).
 */
static DWORD g_ms_connection,g_ms_endpoint,g_ms_birth,g_ms_stamp,g_ms_warm;
static BYTE g_ms_sid[8];
static int ms_signatures(DWORD b){
 static const BYTE host[]={0x8b,0x81,0xa8,0x0c,0,0,0xc3};
 static const BYTE endpoint[]={0x89,0x85,4,0x0b,0,0};
 static const BYTE half[]={0x2b,0xc1,0xd1,0xe8,0x89,0x86,0x54,0x17,0,0};
 static const BYTE filtered[]={0xf3,0x0f,0x11,0x9e,0x58,0x17,0,0};
 static const BYTE clock[]={0x8b,0x4c,0x24,4,0x89,1,0xc7,0x41,4,0,0,0,0,0x8b,0xc1,0xc3};
 return mi_roster_signatures(b)&&mi_roster_bytes(b+0x23c780,host,sizeof(host))&&
  mi_roster_bytes(b+0x25bef3,endpoint,sizeof(endpoint))&&
  mi_roster_bytes(b+0x26fd21,half,sizeof(half))&&mi_roster_bytes(b+0x26fd7d,filtered,sizeof(filtered))&&
  mi_roster_bytes(b+0x2325a6,clock,sizeof(clock))&&
  guide72_range(b+0x2325a0,6,0)&&*(WORD*)(ULONG_PTR)(b+0x2325a0)==0x15ff&&
  host_read(b,0x2325a2)==b+0x158b948;
}
static void ms_capture(MI_SERVER_PING *s){
 DWORD b=g_fov_base,m=b+0x153e520,c=0,h=0,e=0,birth,stamp,now,clock,ip=0,routeip=0,routeport=0;float half;
 SR_PEER_MAP *map;SOCKADDR_IN to;int keep=0;
 mem_zero(s,sizeof(*s));
 if(!g_remote_dedicated_active||!g_remote_dedicated_kid_valid||!b||!mi_roster_signatures(b))goto reset;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(b+0x231550))();
 if(!guide72_range(m,0xe2c,0)||host_read(m,0x68)!=7||
    *(BYTE*)(ULONG_PTR)(m+0xadc)||*(BYTE*)(ULONG_PTR)(m+0xadd)||
    !cn_equal((BYTE*)(ULONG_PTR)(m+0xade),g_remote_dedicated_kid.ab,8))goto done;
 s->dedicated=1;
 if(!ms_signatures(b))goto done;
 c=host_read(m,0xe28);h=host_read(m,0xca8);
 if(!guide72_range(c,12,0)||!guide72_range(h,0xb08,0)||host_read(h,0x44)!=m||
    *(BYTE*)(ULONG_PTR)(h+0x1b0)||!*(BYTE*)(ULONG_PTR)(h+0x1b1))goto done;
 e=host_read(h,0xb04);
 if(!guide72_range(e,0x1764,0)||host_read(e,0x50)!=h||host_read(e,0x170)!=2)goto done;
 /* Virtual address is host order here; peer-map keys use network order. */
 ip=host_read(e,0x158);ip=(ip>>24)|((ip>>8)&0xff00)|((ip<<8)&0xff0000)|(ip<<24);
 map=host_read(e,0x15c)==0?peer_map_by_virtual(ip):0;
 if(map&&peer_kid_equal(map,&g_remote_dedicated_kid)&&map->route_ip&&map->route_port){
  mem_zero(&to,sizeof(to));to.sin_family=AF_INET;to.sin_addr.s_addr=map->route_ip;to.sin_port=map->route_port;
  cn_lan_out(ip,&to);
  routeip=to.sin_addr.s_addr;routeport=to.sin_port;
  s->route=sr176_is_relay_addr(&to,sizeof(to))?2:1;
 }
 /* Wait for a receive-time change after first observing this connection.
  * This excludes uninitialized/reused filter storage on join and reconnect. */
 birth=host_read(e,0x190);stamp=host_read(e,0x1748);
 if(host_read(e,0x174c)!=0||host_read(e,0x1744)!=0)goto done;
 clock=host_read(b,0x158b948);if(!guide72_range(clock,1,0))goto done;
 now=((PFN_GetTickCount)(ULONG_PTR)clock)();
 if((DWORD)(now-stamp)>=15000||(DWORD)(stamp-birth)>0x7fffffffUL)goto done;
 if(c!=g_ms_connection||e!=g_ms_endpoint||birth!=g_ms_birth||!cn_equal(g_ms_sid,g_remote_dedicated_kid.ab,8)){
  g_ms_connection=c;g_ms_endpoint=e;g_ms_birth=birth;g_ms_stamp=stamp;g_ms_warm=0;
  memcpy(g_ms_sid,g_remote_dedicated_kid.ab,8);
 }else if(stamp!=g_ms_stamp){g_ms_stamp=stamp;g_ms_warm=1;}
 keep=1;if(!g_ms_warm)goto done;
 half=*(const float*)(ULONG_PTR)(e+0x1758);
 /* Ordered comparisons reject NaN, infinity, negatives and implausible data. */
 if(!(half>=0.0f&&half<=5000.0f))goto done;
 s->ms=(DWORD)(half*2.0f+0.5f);s->measured=1;
done:
 ((MI_ROSTER_LOCK)(ULONG_PTR)(b+0x231560))();
 c21_report(s,c,h,e,ip,routeip,routeport);
 if(keep)return;
reset:g_ms_connection=g_ms_endpoint=g_ms_birth=g_ms_stamp=g_ms_warm=0;
}
