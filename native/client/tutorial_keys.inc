/* Chapter lessons use assigned retail slots. Keep the game's input dispatcher
 * in charge of lesson notifications, action locks and the actual ability. */
static DWORD g_tk_dispatch_human, g_tk_prompt_installed, g_tk_slot_entered;
#define TK_NO_ACTION 0xffffffffUL
/* Retail snapshots the training selection in GameType+68. Both halves of
 * a chapter can use GameTypeSP. The active session map index is the one
 * read by the game's chapter-result handler at 75ac8f. */
static int tk_training_world(void){
 DWORD world=kbm1_u32(g_kbm1_base+0xe7905c),vt;
 if(!guide72_range(world,0x69,0)||!*(BYTE*)(ULONG_PTR)(world+0x68))return 0;
 vt=kbm1_u32(world)-g_kbm1_base;
 return vt==0xb5b434||vt==0xb486b4||vt==0xb489a4||vt==0xb48c84;
}
static DWORD tk_training_selection(DWORD *lesson_chapter){
 DWORD ui,catalog,offset,begin,end,index,item,entry,chapter,bot;
 if(!tk_training_world())return TK_NORMAL;
 ui=kbm1_u32(g_kbm1_base+0xe77b7c);
 if(!guide72_range(ui,0xcc,0)||kbm1_u32(ui)!=g_kbm1_base+0xb431dc)return TK_PENDING;
 /* Read the already-loaded catalog handle (710ccc). Never load assets from
  * an input callback. The two table layouts mirror the lookup at 744f60. */
 catalog=kbm1_resolve(kbm1_u32(ui+0xc8),0xb4);
 if(!catalog)return TK_PENDING;
 offset=*(BYTE*)(ULONG_PTR)(g_kbm1_base+0x1553f7c)?0x7c:0xac;
 begin=kbm1_u32(catalog+offset);end=kbm1_u32(catalog+offset+4);
 index=kbm1_u32(g_kbm1_base+0x153f4f8);
 if(!begin||end<begin||((end-begin)&3)||
    (index==0&&kbm1_u32(g_kbm1_base+0x153f4fc)==0x80000000UL)||
    index>=(end-begin)/4||!guide72_range(begin+index*4,4,0))return TK_PENDING;
 item=kbm1_u32(begin+index*4);
 if(!guide72_range(item,0x1c,0))return TK_PENDING;
 entry=kbm1_u32(item+0x18);
 if(!guide72_range(entry,0x4c,0)||!*(BYTE*)(ULONG_PTR)(entry+0x41))return TK_PENDING;
 chapter=kbm1_u32(entry+0x48);bot=*(BYTE*)(ULONG_PTR)(entry+0x42);
 if(chapter<1||chapter>6||bot>1)return TK_PENDING;
 if(lesson_chapter&&!bot)*lesson_chapter=chapter;
 return bot?TK_BOT:TK_LESSON;
}
static DWORD tk_training_mode(void){return tk_training_selection(0);}
static int tk_lesson(void){return tk_training_mode()==TK_LESSON;}
static int tk_preserve_assignments(void){
 DWORD mode=tk_training_mode();
 return mode==TK_LESSON||mode==TK_PENDING;
}
static DWORD tk_ability(DWORD human,DWORD slot){
 DWORD row=human+0x338+slot*16,tech=kbm1_u32(row),magic=kbm1_u32(row+4);
 DWORD thrown=kbm1_u32(row+8),i;
 static const DWORD tech_ids[]={11,19,16,14};
 if(magic!=TK_NO_ACTION&&tech==TK_NO_ACTION&&thrown==TK_NO_ACTION){
  if(magic==4)return 8; /* Smoke */
  for(i=0;i<6;++i)if(kbm2_ids[i]==magic)return i;
 }else if(tech!=TK_NO_ACTION&&magic==TK_NO_ACTION&&thrown==TK_NO_ACTION){
  for(i=0;i<4;++i)if(tech_ids[i]==tech)return 9+i;
 }else if(thrown!=TK_NO_ACTION&&magic==TK_NO_ACTION&&tech==TK_NO_ACTION){
  for(i=6;i<8;++i)if(kbm2_ids[i]==thrown)return i;
 }
 return TK_NO_ACTION;
}
static DWORD tk_slot(DWORD human,DWORD ability){
 DWORD i;
 for(i=0;i<3;++i)if(tk_ability(human,i)==ability)return i;
 return TK_NO_ACTION;
}
static int tk_slot_key(DWORD human,DWORD mask,DWORD chapter){
 /* Script-required casts still wait for the lesson to grant the slot. Other
  * abilities use their normal controls until the player assigns them. */
 if(chapter==2&&(mask==1||mask==2))return 1;
 if(mask==(1UL<<4)||mask==(1UL<<9)||mask==(1UL<<12))return 1;
 if(!mask||(mask&(mask-1))||!kbm1_is_human(human))return 0;
 return tk_slot(human,__builtin_ctzl(mask))!=TK_NO_ACTION;
}
typedef BYTE (__thiscall *TK_DISPATCH)(void*,DWORD,float,float,DWORD,DWORD,DWORD);
/* The legacy input table can still contain the player's old wheel binding
 * until they save modern Controls. Let retail handle that physical edge. */
static int tk_native_wheel_key(DWORD input,DWORD ability){
 DWORD pairs,count,i,key,action;
 if(!guide72_range(input,0x6c,0))return 1;
 pairs=kbm1_u32(input+0x64);count=kbm1_u32(input+0x68);
 if(count>4096||(count&&!guide72_range(pairs,count*8,0)))return 1;
 for(i=0;i<count;++i){
  key=kbm1_u32(pairs+i*8);action=kbm1_u32(pairs+i*8+4);
  if((action==64||action==79)&&
     (key==g_k25_keys[ability][0]||key==g_k25_keys[ability][1])&&k25_physical_down(key,K25_UNBOUND))return 1;
 }
 return 0;
}
static DWORD tk_dispatch(DWORD human,DWORD button,DWORD physical_ability,DWORD *result,DWORD *slot_entered){
 DWORD manager,input,is_mouse=0,j;
 DWORD world=kbm1_u32(g_kbm1_base+0xe7905c);
 if(!guide72_range(world,0x38e,0)||*(BYTE*)(ULONG_PTR)(world+0x38d))return 10;
 if(((KBM2_THIS0)(ULONG_PTR)(g_kbm1_base+0x37e2a0))((void*)(ULONG_PTR)human))return 11;
 manager=kbm1_resolve(kbm1_u32(human+0x2e0),0x1bc);
 if(!manager||kbm1_u32(manager)!=g_kbm1_base+0xb4aa64||
    kbm1_u32(manager+0x10)!=kbm1_u32(human+4))return 30;
 input=kbm1_resolve(kbm1_u32(manager+0x20),4);
 if(!input||!guide72_range(kbm1_u32(input),0x54,0)||
    !kbm2_native_method(kbm1_u32(kbm1_u32(input)+0x50)))return 30;
 /* Physical key class follows the button that produced this edge, including
  * a secondary mouse bind on an otherwise keyboard-bound ability. */
 if(button==79&&tk_native_wheel_key(input,physical_ability))return 0;
 for(j=0;physical_ability<K25_COUNT&&j<2;++j){
  DWORD key=g_k25_keys[physical_ability][j];
  if(key>=0xb0&&key<=0xb7&&k25_physical_down(key,K25_UNBOUND))is_mouse=1;
 }
 g_tk_slot_entered=0;g_tk_dispatch_human=human;
 *result=((TK_DISPATCH)(ULONG_PTR)(g_kbm1_base+0x39b530))((void*)(ULONG_PTR)manager,
    button,0.0f,0.0f,2,0,is_mouse);
 g_tk_dispatch_human=0;*slot_entered=g_tk_slot_entered;
 return 0;
}
static DWORD tk_press(DWORD human,DWORD action,DWORD *result,DWORD *slot_entered){
 DWORD slot=tk_slot(human,action);
 if(slot==TK_NO_ACTION)return 27;
 return tk_dispatch(human,65+slot,action,result,slot_entered);
}

static DWORD g_tk_equip_down,g_tk_digits_down=7;
/* The PC assignment lesson labels slot 1 as the '1' key in its text.
 * 1/2/3 select an assignment only while the wheel is visible. Opening,
 * closing, assigning and casting all go through the retail dispatcher. */
static void tk_assignment_input(DWORD human,DWORD open,DWORD equip_edge,DWORD down,DWORD equip){
 DWORD digits=0,edges,slot,button,ignored=0,entered=0,pawn=0,owner=0;
 if(open){
  for(slot=0;slot<3;++slot)if(k25_physical_down(0x1b+slot,K25_UNBOUND))digits|=1UL<<slot;
 }
 edges=digits&~g_tk_digits_down;g_tk_digits_down=open?digits:7;
 if(!kbm11_local_keyboard(human)||kbm2_game_gate_input(human,&pawn,&owner,0,TK_ASSIGNMENT,0)||
    (pGetAsyncKeyState(0x5b)&0x8000)||(pGetAsyncKeyState(0x5c)&0x8000)){
  g_kbm2_armed=0;return;
 }
 if(!g_kbm2_armed){if(!digits&&!down&&!equip)g_kbm2_armed=1;return;}
 if(equip_edge)button=79;
 else if(open&&(edges==1||edges==2||edges==4))button=edges==1?65:edges==2?66:67;
 else return;
 tk_dispatch(human,button,button==79?13:TK_NO_ACTION,&ignored,&entered);
}
static int tk_token(const WORD *s,const char *token){
 WORD c;while(*token){c=*s++;if(c>='A'&&c<='Z')c+=32;
  if(c!=(BYTE)*token++)return 0;}
 return *s==']';
}
/* Resolve the local profile's human exactly as the original text formatter
 * does. A lesson can build its caption before the first mouse callback. */
static DWORD tk_prompt_human(void){
 typedef DWORD (__thiscall *LOCAL_HUMAN)(void*,DWORD);
 DWORD user=k25_user(),profile,players;
 if(user>=4)return 0;
 profile=kbm1_u32(g_kbm1_base+0x113cdc0+4*user);
 players=kbm1_u32(g_kbm1_base+0xe79074);
 if(!guide72_range(profile,0x54,0)||!guide72_range(players,0xa0,0))return 0;
 return ((LOCAL_HUMAN)(ULONG_PTR)(g_kbm1_base+0xec4e0))((void*)(ULONG_PTR)players,profile+8);
}
typedef WORD *(CDECL *TK_FORMAT)(DWORD,WORD*,WORD*,DWORD);
static WORD *CDECL tk_prompt(DWORD context,WORD *token,WORD *out,DWORD cap){
 WORD label[32];DWORD ability=TK_NO_ACTION,i,human,chapter=0,slot;const WORD *end=token;
 if(token&&out&&cap&&tk_training_selection(&chapter)==TK_LESSON&&k25_mode()==0){
  if(tk_token(token,"toggle binding"))ability=13;
  else if(tk_token(token,"treeoflifemagic"))ability=0;
  else if(tk_token(token,"resurrectionmagic"))ability=1;
  else if(tk_token(token,"glidertech"))ability=9;
  else if(tk_token(token,"teleportmagic"))ability=4;
  else if(tk_token(token,"activate binding slot1")||tk_token(token,"activate binding slot2")||tk_token(token,"activate binding slot3")){
   slot=token[sizeof("activate binding slot")-1]-'1';
   human=tk_prompt_human();
   if(chapter==2||!kbm1_is_human(human)||*(BYTE*)(ULONG_PTR)(human+0x67c)||tk_ability(human,slot)==TK_NO_ACTION){
    out[0]=0;if(cap>1){out[0]=(WORD)('1'+slot);out[1]=0;}
    while(*end!=']')++end;return (WORD*)end;
   }
   ability=tk_ability(human,slot);
  }
  if(ability!=TK_NO_ACTION){
   k25_load();k25_label(ability,label);
   if(!label[0]){
    /* Retail lazily initializes the localized unbound string. Its legacy
     * slot could still have a key in an old profile. Use the ability state. */
    WORD *cursor=((TK_FORMAT)(ULONG_PTR)(g_kbm1_base+0x36c420))(context,token,out,cap);
    const WORD *unbound=*(const WORD**)(ULONG_PTR)(g_kbm1_base+0x155419c);
    if(unbound){for(i=0;i+1<cap&&unbound[i];++i)out[i]=unbound[i];out[i]=0;}
    return cursor;
   }else{
    for(i=0;i+1<cap&&label[i];++i)out[i]=label[i];out[i]=0;
    while(*end!=']')++end;
    return (WORD*)end; /* The caller consumes the closing bracket. */
   }
  }
 }
 return ((TK_FORMAT)(ULONG_PTR)(g_kbm1_base+0x36c420))(context,token,out,cap);
}
static void tk_install(void){
 DWORD site=g_kbm1_base+0x1667bc;BYTE patch[5];
 if(!guide72_signature(site,(const BYTE*)"\xe8\x5f\x5c\x20\x00",5))return;
 patch[0]=0xe8; *(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)tk_prompt-(site+5);
 if(guide72_patch(site,patch,5))g_tk_prompt_installed=1;
}
