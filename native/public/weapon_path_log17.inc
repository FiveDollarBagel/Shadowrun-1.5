/* Snapshot one bounded path under the observer try-lock; format and write
 * only after unlocking, on the normal diagnostic sampling path.
 * Never dereference stored game pointers. Serial checks prevent slot reuse
 * from associating another throw's contacts with this release. */
__declspec(noinline) static void wd17_log_contacts(DWORD serial,DWORD cast,DWORD kind,const WD17_CONTACTS *c){
 DWORD i,k;char line[768],*p;
 p=m109_cat(line,"WD17 CONTACTS");wd1_field(&p," id=",serial);wd1_field(&p," cast=",cast);
 wd1_field(&p," kind=",kind);wd1_field(&p," total=",c->total);wd1_field(&p," kept=",c->kept);
 wd1_field(&p," invalid=",c->invalid);wd1_field(&p," captured=",c->captured);
 wd1_field(&p," pawn_skipped=",c->pawn_skipped);wd1_field(&p," weapon_skipped=",c->weapon_skipped);
 *p=0;m109_atomic_line(line);
 for(i=0;i<c->captured&&i<16;i++){
  p=m109_cat(line,"WD17 CONTACT");wd1_field(&p," id=",serial);wd1_field(&p," cast=",cast);
  wd1_field(&p," kind=",kind);wd1_field(&p," index=",i);p=m109_cat(p," words=");
  for(k=0;k<16;k++){if(k)p=m109_cat(p,",");p=m109_hex(p,c->words[i][k]);}
  *p=0;m109_atomic_line(line);
 }
}
__declspec(noinline) static void wd17_log(DWORD index,DWORD serial){
 DWORD i,seen,count;WD17_PATH d;char line[768],*p;
 if(index>=16||!serial||!wd1_lock())return;
 if(g_wd1_drops[index].serial!=serial||g_wd17_paths[index].serial!=serial){g_wd1_lock=0;return;}
 seen=g_wd17_paths[index].seen;g_wd1_lock=0;count=seen<9?seen:9;
 p=m109_cat(line,"WD17 REJECTED_PATHS");wd1_field(&p," id=",serial);
 wd1_field(&p," seen=",seen);wd1_field(&p," captured=",count);wd1_field(&p," omitted=",seen-count);
 *p=0;m109_atomic_line(line);
 for(i=0;i<count;i++){
  if(!wd1_lock())return;
  if(g_wd1_drops[index].serial!=serial||g_wd17_paths[index].serial!=serial){g_wd1_lock=0;return;}
  d=g_wd17_paths[index].paths[i];g_wd1_lock=0;
  p=m109_cat(line,"WD17 PATH");wd1_field(&p," id=",serial);wd1_field(&p," cast=",d.cast);
  wd1_field(&p," ordinal=",d.ordinal);wd1_field(&p," trial=",d.trial);
  wd1_field(&p," sweep_reason=",d.sweep_reason);wd1_field(&p," overlap_reason=",d.overlap_reason);
  wd1_vector(&p," start=",d.start);wd1_vector(&p," end=",d.end);*p=0;m109_atomic_line(line);
  wd17_log_contacts(serial,d.cast,0,&d.sweep);wd17_log_contacts(serial,d.cast,1,&d.overlap);
 }
}
