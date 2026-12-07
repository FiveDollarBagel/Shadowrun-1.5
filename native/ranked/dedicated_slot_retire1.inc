/* DSR1: dedicated native conduit-slot retirement.
 * Patch 3 66B980 releases the native conduit; final store 66BAD5 makes the
 * 0x9800-byte slot inactive. Bank backpointer +4C is initialized by 6671CB.
 * Retire our VIP only after this store and after all 18 bank slots are checked.
 * No expiry timers, IP-only identity reassignment, or relay steering.
 */
static DWORD g_dsr1_base,g_dsr1_cont,g_dsr1_installed,g_dsr1_attempted,g_dsr1_logs;
static void dsr1_log(DWORD slot,DWORD vip,DWORD why,DWORD refs,DWORD maps,DWORD peers){
 char line[256],*p=line;
 dsd2_retire(slot,vip,why,refs,maps,peers);
 if(g_dsr1_logs>=128)return;g_dsr1_logs++;
 p=m109_cat(p,"DSR1 RETIRE slot=");p=m109_hex(p,slot);
 p=m109_cat(p," vip=");p=m109_hex(p,vip);
 p=m109_cat(p," result=");p=m109_hex(p,why);
 p=m109_cat(p," live_refs=");p=m109_hex(p,refs);
 p=m109_cat(p," maps=");p=m109_hex(p,maps);
 p=m109_cat(p," peers=");p=m109_hex(p,peers);*p=0;m109_atomic_line(line);
}
static DWORD dsr1_swap(DWORD v){return(v>>24)|((v>>8)&0xff00UL)|((v<<8)&0xff0000UL)|(v<<24);}
static void CDECL dsr1_released(DWORD slot);
static void CDECL dsr1_released_pm2_body(DWORD slot){
 DWORD bank=0,delta,i,hostip,vip=0,refs=0,maps=0,peers=0;BYTE*o;SR_PEER_MAP*m;XNADDR local;DWORD handoff_ip=0,handoff_port=0;SR176_PEERID handoff_peer;mem_zero(&handoff_peer,sizeof(handoff_peer));
 /* The native slot has just been freed. Invalid/unrecognized layout must
    leave all compatibility maps unchanged. Result codes are documented. */
 if(!g_dedicated_advert_active||!g_dsr1_installed)return;
 if(!guide72_range(slot,0x9800,0)){dsr1_log(slot,0,1,0,0,0);return;}
 o=(BYTE*)(ULONG_PTR)slot;hostip=*(DWORD*)(o+0x158);vip=dsr1_swap(hostip);
 bank=*(DWORD*)(o+0x4c);
 if(o[0x97f8]||!bank||bank>0xfff54fefUL||slot<bank+0x10){dsr1_log(slot,vip,1,0,0,0);return;}
 delta=slot-bank-0x10;
 if(delta>=18UL*0x9800UL||delta%0x9800UL||!guide72_range(bank,0xab010,0)){
  dsr1_log(slot,vip,1,0,0,0);return;
 }
 if(*(DWORD*)(o+0x15c)||!is_virtual_peer_ip(vip)){dsr1_log(slot,vip,2,0,0,0);return;}
 for(i=0;i<18;i++){
  BYTE*q=(BYTE*)(ULONG_PTR)(bank+0x10+i*0x9800UL);
  /* Every bank backlink must agree before trusting the fixed array. */
  if(*(DWORD*)(q+0x4c)!=bank){dsr1_log(slot,vip,1,0,0,0);return;}
  if(q[0x97f8]&&*(DWORD*)(q+0x158)==hostip)refs++;
 }
 if(g_pm2.enabled&&!pm2_native_refs(vip,&refs)){dsr1_log(slot,vip,1,0,0,0);return;}
 if(refs){dsr1_log(slot,vip,3,refs,0,0);return;}
 m=peer_map_by_virtual(vip);
 if(!m){dsr1_log(slot,vip,4,0,0,0);return;}
 /* Only a mapping tagged to the currently advertised dedicated game SID.
    Any second session sharing this address prevents cleanup. */
 if(!g_dedicated_locator_identity_valid||!peer_kid_equal(m,&g_dedicated_locator_kid)){
  dsr1_log(slot,vip,5,0,0,0);return;
 }
 sr176_local_xna(&local);
 for(i=0;i<SR176_MAX_PEERS;i++){
  SR176_PEER*p=&g_sr176_peers[i];if(!p->used||p->virt_ip!=vip)continue;
  if(!sr176_bytes_equal(p->sid,g_dedicated_locator_kid.ab,8)||
     sr176_peerid_equal(p->peer,sr176_peer_id(p->sid,&local))){dsr1_log(slot,vip,5,0,0,0);return;}
  handoff_peer=p->peer;peers++;
 }
 /* Ambiguous/no mesh owner: observe instead of guessing. */
 if(peers!=1){dsr1_log(slot,vip,6,0,0,0);return;}
 if(m->real_ip==m->route_ip&&m->real_port==m->route_port){handoff_ip=m->real_ip;handoff_port=m->real_port;}
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&g_peer_map[i].virt_ip==vip){
  pm2_clear_slot(i);maps++;
 }
 for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&g_sr176_peers[i].virt_ip==vip)mem_zero(&g_sr176_peers[i],sizeof(g_sr176_peers[i]));
 if(g_inbound_hint_virt_ip==vip){g_inbound_hint_virt_ip=0;g_inbound_hint_port=0;g_inbound_hint_armed=0;}
 dsr1_log(slot,vip,0,0,maps,peers);
 dsr3_retired(bank,vip,handoff_ip,handoff_port,handoff_peer.hi,handoff_peer.lo);
}
static void CDECL dsr1_released(DWORD slot){int held=pm2_scope_enter();dsr1_released_pm2_body(slot);pm2_scope_leave(held);}

__declspec(naked) static void dsr1_release_wrap(void){__asm{
 /* Replay the exact native store first. Preserve GP, flags and FP/SIMD state. */
 mov byte ptr [esi+97F8h],bl
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,10h
 push esi
 call dsr1_released
 add esp,14h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 jmp dword ptr [g_dsr1_cont]
}}
static int dsr1_bytes(DWORD p,const BYTE*s,DWORD n){DWORD i;if(!guide72_range(p,n,0))return 0;for(i=0;i<n;i++)if(((BYTE*)(ULONG_PTR)p)[i]!=s[i])return 0;return 1;}
static int dsr1_signatures(DWORD b){
 static const BYTE release[]={0x89,0x5e,0x50,0x88,0x9e,0xf8,0x97,0,0,0x8b,0x4c,0x24,0x64};
 static const BYTE backlink[]={0x8d,0x46,0x5c,0xb9,0x12,0,0,0,0x89,0x30,0x05,0,0x98,0,0,0x83,0xe9,1};
 static const BYTE key[]={0x8b,0x48,0x44,0x89,0x8e,0x54,1,0,0,0x8b,0x50,0x48,0x89,0x96,0x58,1,0,0,0x8b,0x48,0x4c,0x89,0x8e,0x5c,1,0,0};
 return b&&dsr1_bytes(b+0x26bad2,release,sizeof(release))&&dsr1_bytes(b+0x2671cb,backlink,sizeof(backlink))&&dsr1_bytes(b+0x26c785,key,sizeof(key));
}
static void dsr1_install(void){
 DWORD b;BYTE patch[6];
 if(g_dsr1_attempted||!g_dedicated_advert_active)return;g_dsr1_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!dsr1_signatures(b)){m109_atomic_line("DSR1 NOT_INSTALLED signature/API mismatch; HOST19 routing retained");return;}
 g_dsr1_base=b;g_dsr1_cont=b+0x26badb;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)dsr1_release_wrap-(b+0x26bada);patch[5]=0x90;
 if(!guide72_patch(b+0x26bad5,patch,6)){m109_atomic_line("DSR1 NOT_INSTALLED protection failed; HOST19 routing retained");return;}
 g_dsr1_installed=1;m109_atomic_line("DSR1 installed: dedicated native slot retirement; shared live addresses retained");
}
