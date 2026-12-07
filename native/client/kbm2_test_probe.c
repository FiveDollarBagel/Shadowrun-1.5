/* Verification only; NEVER include this translation unit in the shipping DLL.
 * Exposes addresses to the emulator, without replacing implementation logic. */
#include "xlive_generated.c"
EXPORT DWORD CDECL kbm30_test_address(DWORD id){
 static const void *a[]={g_kbm7_layout,g_kbm5_cell,g_kbm5_source_bounds};
 return id<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[id]:0;
}
EXPORT DWORD CDECL kbm5_test_address(DWORD id){
 static const void *addresses[]={kbm5_dispatch,kbm5_install,kbm5_entry_wrap,kbm5_queue_wrap,kbm5_state_wrap,
 &g_kbm5_installed,&g_kbm5_private,&g_kbm5_submit,&g_kbm5_entry_cont,&g_kbm5_queue_cont,&g_kbm5_state_cont,
 &g_kbm5_capture,&g_kbm5_thread,&g_kbm5_role,&g_kbm5_count,g_kbm5_commands,g_kbm5_roles,
 g_kbm5_human,g_kbm5_controls,kbm5_clip,kbm5_measure,kbm5_capture_cell,kbm5_capture_command,
 &pGetCurrentThreadId,&g_kbm5_current_icon,&g_kbm5_current_owned,kbm5_icon,kbm5_dots,kbm5_tintdots,kbm5_charge,
 &g_kbm5_gate,&g_kbm5_success,&g_kbm5_overflow,&g_kbm5_hide_view,&g_kbm5_hide_tick,
 find_module,pe_getproc,&g_kbm5_attempted,kbm5_items};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}
EXPORT DWORD CDECL kbm2_test_address(DWORD id){
 static const void *addresses[]={kbm2_poll,&g_kbm1_base,&g_kbm2_installed,
  &pGetAsyncKeyState,&pGetTickCount,&g_kbm2_foreground,&g_kbm2_xinput,
  &pVirtualQuery,g_kbm2_queue,&g_kbm2_write,&g_kbm2_read,kbm2_mouse_wrap,
  &g_kbm2_cont,&g_kbm2_ui_global,g_kbm2_keys,&g_kbm2_armed,
  kbm2_read_config,&pGetPrivateProfileStringA,kbm2_valid_key};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}

EXPORT DWORD CDECL kbm4_test_address(DWORD id){
 static const void *addresses[]={kbm4_render,kbm4_hud_wrap,&g_kbm4_installed,&g_kbm4_cont,
  &g_kbm4_status,&g_kbm4_pending,kbm4_layout,&g_kbm4_top,&g_kbm4_size,&g_kbm4_device_valid,
  &g_kbm4_device_tick,&g_kbm4_labels,kbm4_install,&g_kbm4_attempted,
  &pVirtualProtect,&g_guide72_flush,m109_atomic_line};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}
EXPORT DWORD CDECL kbm10_test_address(DWORD id){
 static const void *addresses[]={kbm10_toggle,kbm10_block_radial,kbm10_radial_wrap,&g_kbm10_radial_cont,
  g_kbm9_equipment_keys,kbm10_eligible,kbm10_icon_outline,g_kbm10_batch_roles,kbm9_parse_key,kbm9_key_label};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}

EXPORT DWORD CDECL kbm11_test_address(DWORD id){
 static const void *addresses[]={kbm11_activate,kbm11_local_keyboard,kbm11_block_request,kbm11_cleanup,
 kbm11_request_wrap,&g_kbm11_request_cont,kbm11_activate_wrap,&g_kbm11_activate_cont,kbm2_install};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}

EXPORT DWORD CDECL kbm18_test_address(DWORD id){
 static const void *addresses[]={kbm18_matches,kbm18_panel,kbm18_assignment,kbm18_install,
 &g_kbm18_installed,&g_kbm18_capture,&g_kbm18_count,g_kbm18_panels,
 &g_kbm18_panel_calls,&g_kbm18_hint_calls,&g_kbm4_device_manager,&g_kbm4_device_result,
 &g_kbm4_device_valid,&g_kbm4_device_tick,&g_kbm18_attempted};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}

EXPORT DWORD CDECL mi_test_address(DWORD id){
 static const void *addresses[]={mi_install,mi_patch_asset,mi_init,mi_frame,mi_press,mi_bound_wrap,mi_click_wrap,
 &g_mi_installed,&g_mi_ready,&g_fov_base,&g_fov_installed,&g_guide72_installed,
 &g_mi_owner,&g_mi_info,&g_mi_roster,&g_mi_lineage,mi_format,mi_roster_capture,mi_helpers,
 &g_mi_bound_cont,&g_mi_click_other,&g_mi_click_done,mi_open,mi_bound,mi_signatures,
 &g_mi_chat,&g_mi_chat_page,&g_mi_chat_pages,&g_mi_chat_connection,&g_mi_write_all,&g_mi_write_team,mi_map_capture,mi_map_signatures,&g_mi_map_ready,mi_map_sig};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}

EXPORT DWORD CDECL cd_test_address(DWORD id){
 static const void *a[]={cd_install,cd_helpers,cd_draw,cd_frame,cd_should_draw,cd_context,cd_create,cd_destroy,
 &g_cd_installed,&g_cd_root,0 /* retired display-test label slot */,&g_cd_context,&g_cd_manager,&g_cd_original,&g_cd_logs,&g_cd_failed_context,&g_cd_busy,cd_signatures,
 &g_host_lobby,guide72_send_wrap};
 return id<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[id]:0;
}

EXPORT DWORD CDECL cl_test_address(DWORD id){
 static const void *a[]={cl_install,cl_request,cl_message,cl_pump,cl_filter,cl_poll_wrap,cl_send,cl_close,
 &g_cl_installed,&g_cl_state,&g_cl_edit,&g_cl_poll_original,&g_cl_translate,&g_cl_keystate,
 &g_cl_cancel,&g_cl_count,&g_cl_scroll,&g_cl_lines,&g_cl_connection,cl_native_event,
 &g_cl_tick,&g_cl_filter_seen,&g_cl_filter_tick,cl_signatures,cl_enqueue,cl_check_open,
 &g_cl_open_key,&g_cl_channel,&g_cl_sent_tick,cl_display,&g_cl_focus_owned,cl_pc_init,&g_cl_pc_attempted,
 cl_history_page,cl_history_sync,cl_mi_request,&g_cl_mi_owner,cd_editor_scope};
 return id<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[id]:0;
}
EXPORT DWORD CDECL cv_test_address(DWORD id){
 static const void *a[]={cv_fade,cv_name_colour,cv_wrap,cv_update,cv_geometry,cv_draw,cv_device,cv_atlas,cv_destroy,
 &g_cv_ready,&g_cv_count,g_cv_rows,&g_cv_total,&g_cv_scroll,g_cv_draft,&g_cv_caret,&g_cv_sel0,&g_cv_sel1,&g_cv_first,
 &g_cv_vertices,g_cv_vertex,&g_cv_device,&g_cv_texture,0,0,0,&g_cl_capacity,&g_cl_alloc,&g_cl_free,&g_local_instance_tag,cf_open,cf_metrics,&g_cf_font,&g_cf_height,&g_cf_ux,&g_cf_uy,cv_metric,g_cf_kind,&g_cf_white,&g_cf_shader,&g_cf_wrap};
 return id<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[id]:0;
}

/* CI10 compiled transport inspection, verification DLL only. */
EXPORT DWORD CDECL cn_test_address(DWORD index){
 static void* p[]={cn_wire,cn_pump,cn_send,cn_capture,cn_sync,cn_packet,cn_accept,cn_seen,cn_emit,cn_clear,
 &g_cn_peers,&g_cn_pending,&g_cn_sid,&g_cn_epoch,&g_cn_active,&g_cn_side,&g_cn_sendto,host_random,
 &g_sr176_peers,&g_peer_map,&g_game_socket,&g_game_port_net,&g_cn_connection,
 &g_cn_received,&g_cn_delivered,&g_cn_expired,&g_cn_rejected,&g_cn_overflow,&g_cn_head,&g_cn_tail,
 sr176_post_linear,&g_srd_cfg,&g_auto_relay_send_count,&g_sr176_seq,&g_cn_seq,translate_inbound_sockaddr,cn_peer_rtt,&g_cn_timing,mi_format,cn_peer_route,ln_local_ip,&g_ln,&g_ln_bind,cn_lan_out,cn_lan_in,translate_outbound_sockaddr,ln_pump,sr176_ensure_hello,host_filter,sr176_relay_target,cn_lan_invalidate};
 return index<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[index]:0;
}

EXPORT DWORD CDECL ui15_test_address(DWORD i){
 static const void*a[]={menu_return_host,menu_return_install,&g_menu_return_pending,&g_menu_installed,
 mi_allowed,mi_buttons_tick,mi_ping_colour,&g_session_slots,ui15_prepare,ui15_geometry,ui15_frame,
 &g_ui15_owner,&g_ui15_kind,&g_ui15_count,&g_ui15_hidden,g_ui15_fields,
 &g_host_ready,&g_host_owner,&g_host_draft_protected,&g_mi_ping_count,g_mi_ping_colour,
 ui15_draw,&g_remote_dedicated_active,&g_dj15_direct,&g_dj15_relay,&g_dj15_rx_direct,&g_dj15_rx_relay,
 dj15_receive,&g_auto_relay_direct_ip,&g_auto_relay_direct_port};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL ui16_test_address(DWORD i){
 static const void*a[]={ui16_native_text,ui16_native_tick,ui16_scale,menu_click,menu_multi_init,
 &g_menu_owner,&g_menu_browser,&g_menu_multi_ready,&g_menu_browser_flow,host_controls,
 &g_host_access,&g_host51_access_mark};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL ms_test_address(DWORD i){
 static const void*a[]={ms_capture,ms_signatures,&g_remote_dedicated_active,&g_remote_dedicated_kid_valid,
 &g_remote_dedicated_kid,&g_ms_connection,&g_ms_warm,g_mi_ping_colour,&g_mi_ping_count};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}
EXPORT DWORD CDECL c21_test_address(DWORD i){
 static const void*a[]={peer_map_set_at,c21_report,&g_c21_head,&g_c21_tail,&g_c21_dropped,
 &g_c21_lines,&g_c21_reports,&g_c21_tick,g_c21_queue,m109_atomic_line,ms_capture,&g_auto_relay_virt_ip,
 &g_auto_relay_inbound_seen,&g_auto_relay_fallback,&g_dj15_direct,&g_dj15_relay,&g_dj15_rx_direct,&g_dj15_rx_relay};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

/* CI24 inspection addresses exist only in probe.dll, never the shipped DLL. */
EXPORT DWORD CDECL c24_test_address(DWORD i){
 static const void*a[]={sr187_force_known_client_peers_to_relay,c24_selected_dedicated_peer,
 &g_auto_relay_candidate,g_auto_relay_kid,&g_auto_relay_available,&g_auto_relay_logical_port,
 &g_m184_remote_join_count,&g_m184_dedi_xuid_count,append_text,&pGetTickCount};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL c25_test_address(DWORD i){
 static const void*a[]={XNetXnAddrToInAddr,&g_inbound_hint_armed,&g_inbound_hint_virt_ip,&g_inbound_hint_port,
 &g_local_instance_tag,&g_local_bound_port_net,&g_srd_match_count,g_srd_matches,
 (const void*)(ULONG_PTR)sizeof(SRD_MATCH),&g_dedicated_advert_active,sr176_local_xna,
 &g_auto_relay_direct_ip,&g_auto_relay_direct_port,append_line,c25_adopt,c25_local};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

/* LJ2a test-only relay registration inspection; absent from shipping DLL. */
EXPORT DWORD CDECL lj2a_test_address(DWORD i){
 static const void*a[]={g_sr176_sessions,(const void*)(ULONG_PTR)sizeof(g_sr176_sessions),
 sr176_tick,wsproc,sr176_hello_all,sr176_session_find,sr176_send_hello_on};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL k25_test_address(DWORD i){
 static const void *a[]={k25_mode,k25_load,k25_down,k25_label,k25_save,g_k25_keys,&g_k25_user,&g_k25_revision,
 &g_k25_path,k25_menu_install,k25_menu_init,k25_menu_frame,k25_menu_press,k25_draft,k25_commit,k25_node,
 k25_ammo,k25_hud_label,k25_edges,&g_k25_ammo_view,&g_k25_ammo_ready,&g_k25_ammo_scale,g_k25_ammo_colour,
 &g_k25_edge_pairs,&g_k25_menu_ready,&g_k25_menu,&g_k25_canvas,g_k25_controls,&g_k25_installed,k25_reserved,
 &fov_write_ini,&g_fov_path,g_k25_original_rows,k25_create_menu,k25_make,&g_k25_hud_installed};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL k26_test_address(DWORD id){
 static const void *addresses[]={k26_settings_user,k26_settings_mode,k26_identify,&g_k26_menu_user,&g_k26_category,k25_load_user};
 return id<sizeof(addresses)/sizeof(addresses[0])?(DWORD)(ULONG_PTR)addresses[id]:0;
}

EXPORT DWORD CDECL k27_test_address(DWORD id){return id==0?(DWORD)(ULONG_PTR)k27_mode_for_user:0;}

EXPORT DWORD CDECL k28_test_address(DWORD i){
 static const void *a[]={k28_live,k28_visibility,k28_filter,&g_k28_visibility_filter,&g_k28_category_override,k28_dpad,guide72_filter};
 return i<sizeof(a)/sizeof(a[0])?(DWORD)(ULONG_PTR)a[i]:0;
}

EXPORT DWORD CDECL tk1_probe(DWORD i){static const void *p[]={tk_prompt,tk_press,tk_lesson,tk_ability,tk_block_slot,tk_install,&g_tk_prompt_installed,&g_tk_dispatch_human,kbm11_cleanup,kbm11_block_request,&g_kbm2_handle};return i<11?(DWORD)(ULONG_PTR)p[i]:0;}

EXPORT DWORD CDECL kd1_probe(DWORD i){
 static const void *p[]={kd1_apply,kd1_read_preset,&pVirtualProtect};
 return i<sizeof(p)/sizeof(p[0])?(DWORD)(ULONG_PTR)p[i]:0;
}
