/* LJ2: preserve exact local identity for private as well as dedicated joins.
 * CI25 distinguishes local identity from early dedicated-server receive hints.
 * Adopt only an unowned direct map for the exact selected directory endpoint.
 * No timers, route leases, mesh eviction or relay-frame filtering.
 */
static DWORD g_c25_local_logs,g_c25_adopt_logs;
static int c25_session(const XNKID*id){
 return id&&!g_dedicated_advert_active&&g_remote_dedicated_active&&g_remote_dedicated_kid_valid&&
        kid_bytes_equal(id->ab,g_remote_dedicated_kid.ab);
}
static int c25_local(const XNADDR*x,const XNKID*id){
 XNADDR local;
 (void)id;
 if(!x||x->inaOnline.s_addr!=physical_loopback_ip())return 0;
 sr176_local_xna(&local);
 if(x->wPortOnline!=local.wPortOnline||!sr176_bytes_equal(x->abEnet,local.abEnet,6)||
    !sr176_bytes_equal(x->abOnline,local.abOnline,20))return 0;
 if(g_c25_local_logs<16){g_c25_local_logs++;m109_atomic_line("LJ2 SELF exact local identity preserved");}
 return 1;
}
static void c25_adopt(const XNADDR*x,const XNKID*id){
 DWORD i,count=0;SR_PEER_MAP*m=0;
 if(!x||!c25_session(id)||!x->inaOnline.s_addr||x->inaOnline.s_addr==physical_loopback_ip()||
    x->inaOnline.s_addr==0xffffffffUL||is_virtual_peer_ip(x->inaOnline.s_addr)||!x->wPortOnline||
    peer_map_is_relay_endpoint(x->inaOnline.s_addr,x->wPortOnline)||g_auto_relay_fallback)return;
 /* A matching session alone is insufficient: require its listed host endpoint. */
 for(i=0;i<g_srd_match_count;i++)if((g_srd_matches[i].flags&0x80000000UL)&&
    kid_bytes_equal(g_srd_matches[i].info,id->ab)&&g_srd_matches[i].real_ip==x->inaOnline.s_addr&&
    g_srd_matches[i].real_port_net==x->wPortOnline)break;
 if(i==g_srd_match_count)return;
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&
   ((g_peer_map[i].real_ip==x->inaOnline.s_addr&&g_peer_map[i].real_port==x->wPortOnline)||
    (g_peer_map[i].route_ip==x->inaOnline.s_addr&&g_peer_map[i].route_port==x->wPortOnline))){m=&g_peer_map[i];count++;}
 if(count!=1||!m||m->kid_valid||!is_virtual_peer_ip(m->virt_ip)||
    m->real_ip!=x->inaOnline.s_addr||m->route_ip!=x->inaOnline.s_addr||
    m->real_port!=x->wPortOnline||m->route_port!=x->wPortOnline)return;
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(&g_peer_map[i]!=m&&g_peer_map[i].active&&g_peer_map[i].virt_ip==m->virt_ip)return;
 for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&g_sr176_peers[i].virt_ip==m->virt_ip)return;
 peer_map_set(m->virt_ip,x->wPortOnline,x->inaOnline.s_addr,x->wPortOnline);
 peer_map_tag_kid(m->virt_ip,id);
 if(g_inbound_hint_virt_ip==m->virt_ip)g_inbound_hint_armed=0;
 if(g_c25_adopt_logs<16){g_c25_adopt_logs++;m109_atomic_line("CI25 DEDI_ENDPOINT adopted existing unowned direct address");}
}
