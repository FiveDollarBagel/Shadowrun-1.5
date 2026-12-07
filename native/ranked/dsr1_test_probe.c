/* Verification only; never install probe.dll. */
#include "xlive_generated.c"
EXPORT DWORD CDECL dsr1_test_address(DWORD i){
 static const void*a[]={dsr1_released,dsr1_release_wrap,dsr1_signatures,dsr1_install,
 &g_dsr1_installed,&g_dsr1_attempted,&g_dsr1_cont,&g_dsr1_base,&g_dsr1_logs,
 g_peer_map,g_sr176_peers,&g_dedicated_advert_active,&g_dedicated_locator_identity_valid,
 &g_dedicated_locator_kid,&g_local_instance_tag,&g_local_bound_port_net,
 &g_inbound_hint_virt_ip,&g_inbound_hint_port,&g_inbound_hint_armed,
 &g_srd_cfg,&g_game_socket,&g_game_port_net,translate_inbound_sockaddr,XNetXnAddrToInAddr,
 sr176_ensure_hello,m109_atomic_line,append_text,append_line,&pVirtualQuery,find_module,
 &pVirtualProtect,&g_guide72_flush,g_sr176_sessions,XNetUnregisterInAddr,(const void*)(ULONG_PTR)sizeof(g_sr176_sessions)};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

/* Diagnostic verification only: absent from the installed DLL. */
EXPORT DWORD CDECL dsd2_test_address(DWORD i){
 static const void*a[]={dsd2_map,dsd2_rx,dsd2_xna,dsd2_frame,dsd2_retire,dsd2_flush,
 g_d2_queue,&g_d2_lock,&g_d2_head,&g_d2_tail,&g_d2_dropped,&g_d2_count,
 &pGetTickCount,sr176_post_linear,peer_map_set_at,&g_online_host_active,host_filter};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL dsr2_test_address(DWORD i){
 static const void*a[]={dsr2_prime,dsr2_rx,dsr2_reuse,g_r2_note,&g_r2_lock,
 &pGetTickCount,srd_punch_handle_bytes,&g_r2_logs};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL dsr3_test_address(DWORD i){
 static const void*a[]={dsr3_xna,dsr3_retired,g_r3_pending,&g_r3_logs,(const void*)(ULONG_PTR)sizeof(R3_PENDING)};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL dsg1_test_address(DWORD i){
 static const void*a[]={dsg1_guard,dsg1_signatures,dsg1_install,dsg1_flush,
 &g_dsg1_installed,&g_dsg1_attempted,&g_dsg1_cont,&g_dsg1_fail,&g_dsg1_logger,
 &g_dsg1_drops,&g_dsg1_last_type,&g_dsg1_last_queue,&g_dsg1_reported,&g_dsg1_logs};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL dsg2_test_address(DWORD i){
 static const void*a[]={dsg2_guard,dsg2_signatures,dsg2_install,dsg2_flush,
 &g_dsg2_installed,&g_dsg2_attempted,&g_dsg2_cont,&g_dsg2_fail,
 &g_dsg2_drops,&g_dsg2_last_slot,&g_dsg2_last_current,&g_dsg2_last_end,&g_dsg2_last_target,
 &g_dsg2_reported,&g_dsg2_logs};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL dsg3_test_address(DWORD id){
 static const void *a[]={gust2_install,gust2_process,gust2_pre_wrap,gust2_post_wrap,
 &g_gust1_base,&g_gust2_installed,&g_gust2_failed,&g_gust2_pre_cont,&g_gust2_post_cont,&g_gust2_wake,
 &pVirtualQuery,&pVirtualProtect,&g_guide72_flush,m109_atomic_line,gust2_guards,gust2_patches};
 return id<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[id]:0;
}

EXPORT DWORD CDECL a2_test_call(DWORD op,DWORD a,DWORD b,DWORD c,DWORD d){
 switch(op){
 case 1:return host_filter((char*)(ULONG_PTR)a,b,(void*)(ULONG_PTR)c,(INT*)(ULONG_PTR)d);
 case 2:return host_admit_members(a,(const XUID*)(ULONG_PTR)b);
 case 3:host_forget_members(a,(const XUID*)(ULONG_PTR)b);return 0;
 case 4:host_session_reset();return 0;
 case 5:host_session_start((const BYTE*)(ULONG_PTR)a);return 0;
 case 6:host_proof((const BYTE*)(ULONG_PTR)a,(const BYTE*)(ULONG_PTR)b,(BYTE*)(ULONG_PTR)c);return 0;
 }
 return 0;
}
EXPORT DWORD CDECL a2_test_address(DWORD i){static const void*p[]={&g_game_socket,&pGetTickCount,&g_host_random,XSocketSendTo,m109_atomic_line,append_line,append_text,&g_online_host_active,&g_dedicated_advert_active,&g_host_key,&g_host_protected,&g_host_grants,&g_sr176_peers,&g_host_sid,&g_host_sid_valid,&g_host_client,translate_outbound_sockaddr,host_gateway_tick,host_gateway_press};return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL a2_server_probe(DWORD i){static const void*p[]={&g_a2_key_loaded,a2_server_load,&pGetProcAddress};return i<3?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL ri3_test_address(DWORD i){static const void*p[]={ri3_parse_tag,ri3_dedicated_command,ri3_remap_address,ri3_is_game_port,ri3_allowed_uid};return i<5?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL ri3f_transport_address(DWORD i){
 static const void*p[]={sr176_header,sr176_post_linear,host_filter,&g_srd_cfg,sr176_send_linear,sr176_send_wsa,&g_game_port_net,sr176_ensure_hello,sr176_local_xna};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL ri3g_slot_address(DWORD i){
 static const void*p[]={srd_find_dedicated_base_session,session_alloc,
 local_instance_tag,session_make_identity,trace_line,m1993_advdiag,
 dsr1_install,dsg1_install,dsg2_install,sr176_note_host_sid,
 srd_load_config,host_session_start,srd_send_packet_on,srd_local_route_ip,
 &g_srd_cfg,&g_dedicated_session,&g_dedicated_advert_active,
 srd_pack_dedicated_packet};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}
EXPORT DWORD CDECL ri3g_slot_field(DWORD i){
 SR_SESSION_SLOT *s=0;
 switch(i){case 0:return sizeof(*s);case 1:return (DWORD)(ULONG_PTR)&s->creation_flags;
 case 2:return (DWORD)(ULONG_PTR)&s->flags;case 3:return (DWORD)(ULONG_PTR)&s->active;}
 return 0;
}

EXPORT DWORD CDECL ri3h_probe(DWORD i){
 static const void*p[]={ri3h_capture,ri3h_enter_wrap,ri3h_exit_wrap,ri3h_signatures,
 &g_ri3h_base,&g_ri3h_global,&g_ri3h_enter_cont,&g_ri3h_exit_cont,
 &g_ri3h_logs,guide72_range};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL ri3j_probe(DWORD i){
 static const void*p[]={ri3j_capture,ri3j_wrap,ri3j_signatures,&g_ri3j_cont,&g_ri3j_logs,guide72_range};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL ri3k_probe(DWORD i){
 static const void*p[]={ri3k_snapshot,ri3k_cached,ri3k_wrap,ri3k_signatures,
 &g_ri3k_cont,&g_ri3k_enabled,&g_ri3k_logs,&g_ri3k_snapshots,guide72_range};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL ri3l_probe(DWORD i){
 static const void*p[]={ri3l_observe,ri3l_reconcile,ri3l_signatures,&g_ri3l_enabled,
 &g_ri3l_links,&g_ri3l_logs,&g_local_instance_tag,ri3l_peer_slot,ri3l_sweep};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL ri4a_probe(DWORD i){
 static const void*p[]={ri4a_retry,&g_ri4a_logs};
 return i<2?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL rg2_probe(DWORD i){
 static const void*p[]={rg2_read,rg2_policy,rg2_tick,rg2_commit,rg2_wrap,rg2_start_wrap,
 rg2_signatures,rg2_install,rg2_stop,guide72_patch,&g_rg2_base,&g_rg2_installed,
 &g_rg2_attempted,&g_rg2_cont,&g_rg2_fail,&g_rg2_state,&g_rg2_counting,&g_rg2_since,
 &g_rg2_remaining,&g_rg2_launched,&g_rg2_reason,g_rg2_members,&g_rg2_logs,
 &g_rg2_last_tick,&g_rg2_last_mask,&g_rg2_last_reason,rg2_ready_event,rg2_ready_wrap,&g_rg2_ready_cont,&g_rg2_unready_events};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}
EXPORT DWORD CDECL rg3_probe(DWORD i){
 static const void*p[]={rg3_parse,&g_rg3_count,g_rg3_uid,g_rg3_team,
 &g_rg3_diagnostic,g_rg3_run,ri3_allowed_uid,rg3_uid_index,ri3_instance_tag,
 &pGetProcAddress,find_module,append_line,&g_local_instance_tag,&g_rg3_load_lock};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}
EXPORT DWORD CDECL rg4_probe(DWORD i){
 static const void*p[]={rg4_filter,rg4_wrap,rg4_signatures,rg4_install,
 &g_rg4_base,&g_rg4_installed,&g_rg4_attempted,&g_rg4_cont,&g_rg4_seh,
 &g_rg4_logs,&g_rg4_assigned,&g_rg4_blocked};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL rq5_probe(DWORD i){static const void*p[]={&g_rq5_game_port,rq5_parse_port};return i<2?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL rl2d_probe(DWORD i){
 static const void*p[]={XLocatorCreateKey,&g_rl2d_locator_sequence,trace_line,
 &g_local_instance_tag,&g_rg3_load_lock,XNetRegisterKey,
 &g_dedicated_locator_kid,&g_dedicated_locator_key,rg4_install,rg2_install};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}

EXPORT DWORD CDECL dsp1_test_address(DWORD i){
 static const void*a[]={dsp1_observe,dsp1_flush,g_dsp_cb,&g_dsp_cb_lock,&g_dsp_cb_skips,
 &pGetTickCount,&g_dsp_started,&g_dsp_report,&g_dsp_worker_last,&g_dsp_worker_max,
 g_dsp_count,&g_dsp_log_calls,&g_dsp_log_bytes,&g_dsp_log_ms,&g_dsp_log_max,&g_dsp_log_fail,
 &g_dsp_clock,m109_atomic_line,find_module,srd_live_metadata_update_from_qos,
 srd_register_dedicated,srd_capture_dedicated_properties,srd_send_packet_on,
 &g_dedicated_session,g_session_slots,g_dedicated_name,g_dedicated_vector,
 &g_dedicated_browser_flags,&g_srd_live_combo_valid,&g_srd_live_combo_id,
 &g_dedicated_filled_public,&g_dedicated_filled_private,&g_stun_last_register_valid,
 g_stun_last_register,host_session_start,sr176_note_host_sid,stun_send_binding,
 &g_stun_public_active,&g_stun_pending,&g_online_host_active,&g_online_host_kid_active,
 g_online_host_kid,&g_dedicated_capacity_public,&g_dedicated_capacity_private,
 (const void*)(ULONG_PTR)sizeof(SR_SESSION_SLOT),dsp1_log_note};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL dsp1_compat_address(DWORD i){
 static const void*a[]={srd_live_metadata_update_from_qos,srd_register_dedicated,srd_capture_dedicated_properties,
 srd_send_packet_on,&g_dedicated_session,g_session_slots,g_dedicated_name,g_dedicated_vector,
 &g_dedicated_browser_flags,&g_srd_live_combo_valid,&g_srd_live_combo_id,
 &g_dedicated_filled_public,&g_dedicated_filled_private,&g_stun_last_register_valid,g_stun_last_register,
 host_session_start,sr176_note_host_sid,stun_send_binding,&g_stun_public_active,&g_stun_pending,
 &g_online_host_active,&g_online_host_kid_active,g_online_host_kid,&g_dedicated_capacity_public,
 &g_dedicated_capacity_private,(const void*)(ULONG_PTR)sizeof(SR_SESSION_SLOT),srd_local_route_ip,
 srd_directory_heartbeat_tick,&g_srd_directory_heartbeat_tick,stun_patch_register,m1993_advdiag,
 dsr1_install,dsg1_install,dsg2_install,rg4_install,rg2_install,complete_xoverlapped,ri3h_install,ri3j_install,ri3k_install,ri3l_install,ri3l_sweep};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}


EXPORT DWORD CDECL dsg4_test_address(DWORD i){
 static const void *a[]={dsg4_send,dsg4_complete,wsproc,g_dsg4_send,
 &g_dsg4_held,&g_dsg4_peak,&g_dsg4_pending,&g_dsg4_errors,
 dsg4_claim,dsg4_submitted,&g_dsg4_lock,
 XWSASendTo,XWSAGetOverlappedResult,find_module,translate_outbound_sockaddr,
 m91_scan_wsabufs,log_sockaddr,sr176_relay_target,sr176_send_wsa,
 sr176_ensure_hello,sr176_local_xna};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL rbw1_test_address(DWORD i){static const void*a[]={rbw1_install,ct_title_base,&pVirtualProtect,&g_guide72_flush,append_line,find_module};return i<6?(DWORD)(ULONG_PTR)a[i]:0;}
/* PM2 verification only. Not exported by installed xlive.dll. */
EXPORT DWORD CDECL pm2_test_address(DWORD i){
 static const void*a[]={pm2_collect,pm2_pump_wrap,pm2_install,pm2_signatures,
 &g_pm2,g_pm2_lease,&g_pm2_owner,&g_pm2_depth,&g_pm2_base,
 &g_pm2_try_native,&g_pm2_leave_native,&pGetTickCount,&pGetCurrentThreadId,
 pm2_native_refs,pm2_queues_empty,pm2_pending,pm2_scope_enter,pm2_scope_leave,
 peer_map_set_at,pm2_touch,pm2_clear_slot,&g_host_lock,&g_r2_lock,g_host_grants,
 g_r2_note,g_r3_pending,sr176_post_linear_ex,host_filter_ex,sr177_finish_recv,
 m66_cap,XSocketRecvFrom,XWSARecvFrom,XWSAGetOverlappedResult,
 translate_inbound_sockaddr,translate_outbound_sockaddr,wsproc,
 &g_online_host_active,&g_host_protected,&g_host_sid_valid,&g_host_client,
 &g_inbound_hint_armed,&g_inbound_hint_virt_ip,&g_auto_relay_candidate,
 &g_auto_relay_virt_ip,&g_relay_peer_active,&g_relay_peer_virt_ip,
 (const void*)(ULONG_PTR)sizeof(HOST_GRANT),(const void*)(ULONG_PTR)sizeof(R2_NOTE),
 (const void*)(ULONG_PTR)sizeof(R3_PENDING),(const void*)(ULONG_PTR)sizeof(VRECV_TRACK),
 &g_pm2_last_attempt};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL tol2_probe(DWORD i){static const void*p[]={tol2_gate,tol2_support,tol2_install,tol2_wrap,tol2_remove_wrap,tol2_removed,tol2_flush,&g_tol2_enabled,&g_tol2_seeds,&g_tol2_lock,&g_tol2_cont,&g_tol2_taken,&g_tol2_skip,&g_tol2_remove,&g_tol2_attempted,&pVirtualProtect,&g_guide72_flush,m109_atomic_line,&g_tol2_lines};return i<19?(DWORD)(ULONG_PTR)p[i]:sizeof(TOL2_SEED); }
EXPORT DWORD CDECL tol_server_fixture(DWORD i){static const void *p[]={&g_dsg5_base,&pGetTickCount,&pVirtualQuery};return i<3?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL pf1_probe(DWORD i){static const void*p[]={pf1_observe,pf1_install,&g_pf1_enabled,&g_pf1_attempted,&g_pf1_marks,&g_pf1_cont,&g_pf1_seh,m109_atomic_line,&pVirtualProtect,&g_guide72_flush,&pGetCurrentThreadId,&g_pf1_lock,pf1_fall_wrap,pf1_remove_wrap,pf1_death_wrap,pf1_unbind_wrap};return i<16?(DWORD)(ULONG_PTR)p[i]:0;}
EXPORT DWORD CDECL mp1_probe(DWORD i){static const void*p[]={mp1_install,mp1_purchase_wrap,&g_mp1_guard,&g_mp1_cont,&g_mp1_prevented,&g_mp1_last_slot,&g_mp1_last_saved,0,0,0,&g_mp1_attempted,&g_dsg5_base,&g_guide72_flush,&pVirtualProtect,&pVirtualQuery,m109_atomic_line,0,0,0,0,0,&g_online_host_active,&g_dedicated_advert_active};return i<23?(DWORD)(ULONG_PTR)p[i]:0;}
EXPORT DWORD CDECL mp1a_probe(DWORD i){static const void*p[]={mp1a_slot_wrap,&g_mp1a_cont,&g_mp1a_fallbacks};return i<3?(DWORD)(ULONG_PTR)p[i]:0;}
EXPORT DWORD CDECL dsg5_probe(DWORD i){static const void*p[]={dsg5_install,dsg5_flush,&g_dsg5_base,&g_dedicated_advert_active,&g_pf1_enabled,&g_mp1_guard,&pGetTickCount,&pGetCurrentThreadId,&pVirtualQuery,&pVirtualProtect,&g_guide72_flush,m109_atomic_line,find_module,&g_dsg5_attempted,&g_mp1_prevented,&g_mp1a_fallbacks};return i<16?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL wd1_probe(DWORD i){static const void*p[]={wd1_capture,wd1_install,wd1_sample,&g_wd1_enabled,&g_wd1_attempted,&g_wd1_drops,&g_wd1_cont,&g_wd1_physics_addr,dsg6_wall_log,&pVirtualProtect,&g_guide72_flush,&pGetCurrentThreadId,&g_wd1_lock,wd1_start_wrap,wd1_query_wrap,wd1_finish_wrap,&g_wd1_serial,&g_wd1_overflow};return i<18?(DWORD)(ULONG_PTR)p[i]:sizeof(WD1_DROP); }
EXPORT DWORD CDECL wd7_probe(DWORD i){static const void*p[]={wd7_adjust,wd7_contact,wd7_contact_wrap,wd7_wall,wd7_clear,wd7_cast,wd7_signatures,&g_wd7_vt};return i<8?(DWORD)(ULONG_PTR)p[i]:sizeof(WD7_COLLECTOR); }
EXPORT DWORD CDECL wd11_probe(DWORD i){static const void*p[]={wd11_read,wd11_sample,wd11_signatures,&g_wd11_ready,&g_wd11_records,wd11_log};return i<6?(DWORD)(ULONG_PTR)p[i]:(i==6?sizeof(WD11_BODY):sizeof(WD11_RECORD));}
EXPORT DWORD CDECL wd13_probe(DWORD i){static const void*p[]={wd13_gate,wd13_arm,wd13_log,wd13_install,&g_wd13_enabled,&g_wd13_attempted,&g_wd13_leases,&g_wd13_cont,wd13_wrap0,wd13_wrap1,wd13_wrap2};return i<11?(DWORD)(ULONG_PTR)p[i]:sizeof(WD13_LEASE); }
EXPORT DWORD CDECL wd14_probe(DWORD i){static const void*p[]={wd14_gate,wd14_arm,wd14_log,wd14_install,&g_wd14_enabled,&g_wd14_attempted,&g_wd14_leases,&g_wd14_queue,&g_wd14_thread_queue,wd14_wrap0,wd14_wrap1,wd14_wrap2,wd14_wrap3};return i<13?(DWORD)(ULONG_PTR)p[i]:sizeof(WD14_LEASE); }
EXPORT DWORD CDECL wd15_probe(DWORD i){static const void*p[]={wd15_contacts_valid,wd15_inward,wd15_path,wd15_support};return i<4?(DWORD)(ULONG_PTR)p[i]:0;}
EXPORT DWORD CDECL wd16_probe(DWORD i){static const void*p[]={wd16_contact_direction,wd16_vertical_wall};return i<2?(DWORD)(ULONG_PTR)p[i]:0;}
EXPORT DWORD CDECL wd17_probe(DWORD i){static const void*p[]={wd17_record,wd17_log,wd17_reasons,&g_wd17_paths};return i<4?(DWORD)(ULONG_PTR)p[i]:(i==4?sizeof(WD17_RECORD):(i==5?sizeof(WD17_PATH):sizeof(WD17_CONTACTS)));}
EXPORT DWORD CDECL wd20_probe(DWORD i){static const void*p[]={wd20_loose_item,wd20_start_item};return i<2?(DWORD)(ULONG_PTR)p[i]:0;}
EXPORT DWORD CDECL wd18_probe(DWORD i){return i==0?(DWORD)(ULONG_PTR)wd18_direction:0;}
EXPORT DWORD CDECL dsg6_probe(DWORD i){static const void*p[]={dsg6_install,dsg6_flush,&g_dsg6_attempted,&g_wd1_enabled,&g_wd11_ready,&g_wd13_enabled,&g_wd14_enabled};return i<7?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL score_test_address(DWORD i){
    static const void* table[]={score_grant,score_receive,score_flush,&score_head,&score_count,&score_received,&g_host_grants,&g_dedicated_advert_active,&g_host_sid_valid,&g_host_sid,&pGetTickCount,&score_read,m109_atomic_line,score_authority,&score_lost,&g_host_lock,round_clock_set,round_clock_install,&round_clock_base,&round_read_cont,round_clock_read,&pVirtualQuery,&pVirtualProtect,&g_guide72_flush,match_write,&match_utc,&pGetCurrentProcessId,&pCreateFileA,&pWriteFile,&pCloseHandle,&pGetProcAddress};
    return i<sizeof(table)/sizeof(table[0])?(DWORD)(ULONG_PTR)table[i]:sizeof(HOST_GRANT);
}
