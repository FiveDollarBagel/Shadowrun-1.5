/* A2: obtain a dedicated-server challenge proof on a worker, never the XUI
 * thread. The VPS returns only a challenge-bound MAC, never its server key. */
static volatile LONG g_a2_job;
static DWORD g_a2_target,g_a2_proof_ready;
static BYTE g_a2_packet[HOST_WIRE_SIZE];
static int a2_same_request(const BYTE*p){
 return g_a2_target&&g_host_client.state==2&&g_host_client.force_password==2&&
  host_equal(p+8,g_host_client.sid,8)&&host_equal(p+16,g_host_client.nonce,16)&&
  host_equal(p+32,g_host_client.challenge,32)&&rd64le(p+96)==g_host_client.xuid&&
  rd32le(p+104)==g_host_client.generation;
}
static DWORD STDCALL a2_proof_worker(void*unused){
 BYTE request[177],response[33];DWORD i,n,status;(void)unused;
 for(i=0;i<64;i++)request[i]=(BYTE)g_a1_proof[i];request[64]=10;
 memcpy(request+65,g_a2_packet,HOST_WIRE_SIZE);
 status=a1_post(L"/v2/game/admission-proof",(const char*)request,sizeof(request),response,sizeof(response),&n);
 host_lock();
 if(a2_same_request(g_a2_packet)){
  if(status==200&&n==32){memcpy(g_host_client.key,response,32);g_a2_proof_ready=1;g_host_client.last=host_now()-600;}
  else{g_host_client.state=4;m109_atomic_line("A2 dedicated admission proof unavailable or denied");}
 }
 host_unlock();host_wipe(request,sizeof(request));host_wipe(response,sizeof(response));
 host_wipe(g_a2_packet,sizeof(g_a2_packet));__sync_lock_release(&g_a2_job);return 0;
}
static int a2_proof_begin(const BYTE*p){HANDLE h;
 if(__sync_val_compare_and_swap(&g_a2_job,0,1)!=0)return 1;
 memcpy(g_a2_packet,p,HOST_WIRE_SIZE);
 h=a1_thread(0,0,a2_proof_worker,0,0,0);
 if(!h){host_wipe(g_a2_packet,sizeof(g_a2_packet));__sync_lock_release(&g_a2_job);return 0;}
 a1_close(h);return 1;
}
