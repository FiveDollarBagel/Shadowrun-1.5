/* ND1: passive, bounded counters. No socket/native calls, allocation, waits,
 * packet changes or disk writes on network paths. A failed try-lock drops an
 * observation, never delays a packet. Counts are observations, NOT delivery
 * acknowledgements or loss estimates. DWORD time arithmetic handles wrap. */
#define ND1_ROWS 64
typedef struct {
 DWORD used,vip,route,last,last_rx,rx_seen;
 DWORD rx,rx_bytes,tx,tx_bytes,tx_nonzero,async_tx;
 DWORD max_gap,gap50,gap100,gap250,gap1000,control;
} ND1_ROW;
static ND1_ROW g_nd1_rows[ND1_ROWS];
static volatile DWORD g_nd1_lock,g_nd1_dropped;
static DWORD g_nd1_full,g_nd1_truncated,g_nd1_error,g_nd1_errors;
static DWORD g_nd1_frame_tick,g_nd1_max_frame,g_nd1_frame_count,g_nd1_frame_gaps;
static DWORD g_nd1_last_report,g_nd1_started;
static int nd1_lock(void){return !__atomic_exchange_n(&g_nd1_lock,1,__ATOMIC_ACQUIRE);}
static void nd1_unlock(void){__atomic_store_n(&g_nd1_lock,0,__ATOMIC_RELEASE);}
static void nd1_event(DWORD now,DWORD vip,DWORD route,DWORD bytes,DWORD tx,DWORD nonzero,DWORD async,DWORD control){/* Player-side network tracing has been retired. */}
static void nd1_error(DWORD code){/* Player-side network tracing has been retired. */}
static void nd1_frame(DWORD now);
