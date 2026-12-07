/* SHA-256 / HMAC-SHA256, byte-oriented and freestanding. Tested against RFC 4231.
   Passwords are hashed as their exact UTF-16LE bytes (case sensitive). */
static DWORD host_rotr(DWORD x,DWORD n){return (x>>n)|(x<<(32-n));}
static const DWORD host_sha_k[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static void host_wipe(void*p,DWORD n){volatile BYTE*q=(volatile BYTE*)p;while(n--)*q++=0;}
static void host_sha_block(DWORD*s,const BYTE*p){DWORD w[64],a,b,c,d,e,f,g,h,t,u,i;
 for(i=0;i<16;i++)w[i]=((DWORD)p[i*4]<<24)|((DWORD)p[i*4+1]<<16)|((DWORD)p[i*4+2]<<8)|p[i*4+3];
 for(;i<64;i++){a=w[i-15];b=w[i-2];w[i]=w[i-16]+(host_rotr(a,7)^host_rotr(a,18)^(a>>3))+w[i-7]+(host_rotr(b,17)^host_rotr(b,19)^(b>>10));}
 a=s[0];b=s[1];c=s[2];d=s[3];e=s[4];f=s[5];g=s[6];h=s[7];
 for(i=0;i<64;i++){t=h+(host_rotr(e,6)^host_rotr(e,11)^host_rotr(e,25))+((e&f)^((~e)&g))+host_sha_k[i]+w[i];u=(host_rotr(a,2)^host_rotr(a,13)^host_rotr(a,22))+((a&b)^(a&c)^(b&c));h=g;g=f;f=e;e=d+t;d=c;c=b;b=a;a=t+u;}
 s[0]+=a;s[1]+=b;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g;s[7]+=h;host_wipe(w,sizeof(w));
}
static void host_sha(const BYTE*p,DWORD n,BYTE*out){DWORD s[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};BYTE tail[128];DWORD i,off=0,left,blocks;
 while(n-off>=64){host_sha_block(s,p+off);off+=64;}left=n-off;mem_zero(tail,sizeof(tail));for(i=0;i<left;i++)tail[i]=p[off+i];tail[left]=0x80;blocks=left<56?64:128;
 tail[blocks-5]=(BYTE)(n>>29);tail[blocks-4]=(BYTE)(n>>21);tail[blocks-3]=(BYTE)(n>>13);tail[blocks-2]=(BYTE)(n>>5);tail[blocks-1]=(BYTE)(n<<3);
 host_sha_block(s,tail);if(blocks==128)host_sha_block(s,tail+64);for(i=0;i<32;i++)out[i]=(BYTE)(s[i/4]>>(24-8*(i%4)));host_wipe(s,sizeof(s));host_wipe(tail,sizeof(tail));
}
static void host_hmac(const BYTE key[32],const BYTE*p,DWORD n,BYTE*out){BYTE b[256],inner[32];DWORD i;if(n>192){mem_zero(out,32);return;}
 for(i=0;i<64;i++)b[i]=(i<32?key[i]:0)^0x36;for(i=0;i<n;i++)b[64+i]=p[i];host_sha(b,64+n,inner);
 for(i=0;i<64;i++)b[i]=(i<32?key[i]:0)^0x5c;for(i=0;i<32;i++)b[64+i]=inner[i];host_sha(b,96,out);host_wipe(b,sizeof(b));host_wipe(inner,32);
}
static int host_equal(const BYTE*a,const BYTE*b,DWORD n){DWORD i,d=0;for(i=0;i<n;i++)d|=a[i]^b[i];return d==0;}
static int host_key(const unsigned short*p,BYTE out[32]){DWORD n=0;while(n<=HOST_PASS_MAX&&p[n])n++;if(n>HOST_PASS_MAX)return 0;host_sha((const BYTE*)p,n*2,out);return 1;}
typedef BYTE (STDCALL *HOST_RANDOM)(void*,DWORD);
static HOST_RANDOM g_host_random;
static int host_random(void*p,DWORD n){HMODULE a;if(!g_host_random){if(!pLoadLibraryA&&!init_kernel())return 0;a=pLoadLibraryA("advapi32.dll");if(a)g_host_random=(HOST_RANDOM)pGetProcAddress(a,"SystemFunction036");}return g_host_random&&g_host_random(p,n);}
