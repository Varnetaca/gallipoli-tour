/* Nostr minimo per Birra Condivisa: chiavi, firma BIP-340 (Schnorr secp256k1), relay.
   Nessuna libreria esterna: funziona offline e non dipende da CDN. */
(function(G){
const P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const GX=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const mod=(a,m=P)=>{const r=a%m;return r>=0n?r:r+m};
function inv(a,m=P){let [x,y,u,v]=[mod(a,m),m,1n,0n];while(x!==0n){const q=y/x;[x,y]=[y-q*x,x];[u,v]=[v-q*u,u]}return mod(v,m)}
// punti in coordinate jacobiane [X,Y,Z]
const INF=[0n,1n,0n];
function dbl([X,Y,Z]){if(Z===0n||Y===0n)return INF;const Y2=mod(Y*Y),S=mod(4n*X*Y2),M=mod(3n*X*X),X3=mod(M*M-2n*S),Y3=mod(M*(S-X3)-8n*Y2*Y2),Z3=mod(2n*Y*Z);return [X3,Y3,Z3]}
function add(p,q){if(p[2]===0n)return q;if(q[2]===0n)return p;const [X1,Y1,Z1]=p,[X2,Y2,Z2]=q;
 const Z1Z1=mod(Z1*Z1),Z2Z2=mod(Z2*Z2),U1=mod(X1*Z2Z2),U2=mod(X2*Z1Z1),S1=mod(Y1*Z2*Z2Z2),S2=mod(Y2*Z1*Z1Z1);
 if(U1===U2){return S1===S2?dbl(p):INF}
 const H=mod(U2-U1),R=mod(S2-S1),H2=mod(H*H),H3=mod(H*H2),U1H2=mod(U1*H2);
 const X3=mod(R*R-H3-2n*U1H2),Y3=mod(R*(U1H2-X3)-S1*H3),Z3=mod(H*Z1*Z2);return [X3,Y3,Z3]}
function mul(k,pt=[GX,GY,1n]){let r=INF,a=pt;while(k>0n){if(k&1n)r=add(r,a);a=dbl(a);k>>=1n}return r}
function aff([X,Y,Z]){const zi=inv(Z),zi2=mod(zi*zi);return [mod(X*zi2),mod(Y*zi2*zi)]}
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
const unhex=h=>Uint8Array.from(h.match(/../g).map(x=>parseInt(x,16)));
const big=b=>BigInt('0x'+hex(b));
const b32=n=>unhex(n.toString(16).padStart(64,'0'));
const cat=(...a)=>{const o=new Uint8Array(a.reduce((s,x)=>s+x.length,0));let i=0;a.forEach(x=>{o.set(x,i);i+=x.length});return o};
const enc=new TextEncoder();
async function sha(b){return new Uint8Array(await crypto.subtle.digest('SHA-256',b))}
async function tagged(tag,...m){const t=await sha(enc.encode(tag));return sha(cat(t,t,...m))}
function pubFromSec(secHex){const [x]=aff(mul(big(unhex(secHex))));return hex(b32(x))}
async function sign(msg32,secHex,aux){
 let d=big(unhex(secHex));if(d<=0n||d>=N)throw new Error('chiave');
 const [px,py]=aff(mul(d));if(py&1n)d=N-d;
 aux=aux||crypto.getRandomValues(new Uint8Array(32));
 const t=b32(d^big(await tagged('BIP0340/aux',aux)));
 const Pb=b32(px);
 const k0=mod(big(await tagged('BIP0340/nonce',t,Pb,msg32)),N);if(k0===0n)throw new Error('nonce');
 const [rx,ry]=aff(mul(k0));const k=ry&1n?N-k0:k0;const Rb=b32(rx);
 const e=mod(big(await tagged('BIP0340/challenge',Rb,Pb,msg32)),N);
 return hex(cat(Rb,b32(mod(k+e*d,N))));
}
function newKey(){for(;;){const s=crypto.getRandomValues(new Uint8Array(32));const v=big(s);if(v>0n&&v<N)return hex(s)}}
async function finish(ev,secHex){
 ev.pubkey=pubFromSec(secHex);
 const ser=JSON.stringify([0,ev.pubkey,ev.created_at,ev.kind,ev.tags,ev.content]);
 ev.id=hex(await sha(enc.encode(ser)));
 ev.sig=await sign(unhex(ev.id),secHex);
 return ev;
}
/* relay */
function query(relays,filter,{onEvent,onDone,live=true,timeout=6000}={}){
 const socks=[];let pending=relays.length,done=false;const seen=new Set();
 const fin=()=>{if(!done){done=true;onDone&&onDone()}};
 const tm=setTimeout(fin,timeout);
 relays.forEach(u=>{let ws;try{ws=new WebSocket(u)}catch(e){if(--pending===0){clearTimeout(tm);fin()}return}
  socks.push(ws);const sub='bc'+Math.random().toString(36).slice(2,8);let eose=false;
  const end=()=>{if(!eose){eose=true;if(--pending===0){clearTimeout(tm);fin()}}};
  ws.onopen=()=>ws.send(JSON.stringify(['REQ',sub,filter]));
  ws.onmessage=m=>{let d;try{d=JSON.parse(m.data)}catch(e){return}
   if(d[0]==='EVENT'&&d[1]===sub&&d[2]&&!seen.has(d[2].id)){seen.add(d[2].id);onEvent&&onEvent(d[2])}
   else if(d[0]==='EOSE'&&d[1]===sub){end();if(!live)try{ws.close()}catch(e){}}};
  ws.onerror=ws.onclose=()=>end()});
 return {close(){socks.forEach(s=>{try{s.close()}catch(e){}})}};
}
function publish(relays,ev,timeout=7000){
 return new Promise(res=>{let ok=0,left=relays.length,doneF=false;const out=[];
  const fin=()=>{if(!doneF){doneF=true;res({ok,out})}};setTimeout(fin,timeout);
  relays.forEach(u=>{let ws;try{ws=new WebSocket(u)}catch(e){if(--left===0)fin();return}
   ws.onopen=()=>ws.send(JSON.stringify(['EVENT',ev]));
   ws.onmessage=m=>{let d;try{d=JSON.parse(m.data)}catch(e){return}if(d[0]==='OK'&&d[1]===ev.id){if(d[2]){ok++;setTimeout(fin,800)}out.push([u,d[2],d[3]]);try{ws.close()}catch(e){}if(--left===0)fin()}};
   ws.onerror=()=>{out.push([u,false,'errore']);if(--left===0)fin()}})});
}
/* bech32 per npub */
const B32='qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(v){const g=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];let c=1;for(const x of v){const b=c>>25;c=(c&0x1ffffff)<<5^x;for(let i=0;i<5;i++)if(b>>i&1)c^=g[i]}return c}
const hrpX=h=>[...[...h].map(c=>c.charCodeAt(0)>>5),0,...[...h].map(c=>c.charCodeAt(0)&31)];
function conv(d,f,t,pad){let a=0,b=0;const o=[],m=(1<<t)-1;for(const v of d){a=a<<f|v;b+=f;while(b>=t){b-=t;o.push(a>>b&m)}}if(pad&&b)o.push(a<<t-b&m);else if(!pad&&(b>=f||a<<t-b&m))return null;return o}
function npubEncode(h){const d=conv(unhex(h),8,5,true),hr='npub';const c=polymod([...hrpX(hr),...d,0,0,0,0,0,0])^1;const cs=[0,1,2,3,4,5].map(i=>c>>5*(5-i)&31);return hr+'1'+[...d,...cs].map(x=>B32[x]).join('')}
function npubDecode(s){s=String(s).trim().toLowerCase();if(/^[0-9a-f]{64}$/.test(s))return s;const i=s.lastIndexOf('1');if(s.slice(0,i)!=='npub')return null;
 const d=[...s.slice(i+1)].map(c=>B32.indexOf(c));if(d.some(x=>x<0)||polymod([...hrpX('npub'),...d])!==1)return null;const b=conv(d.slice(0,-6),5,8,false);return b&&b.length===32?hex(b):null}
function bechEncode(hr,h){const d=conv(unhex(h),8,5,true);const c=polymod([...hrpX(hr),...d,0,0,0,0,0,0])^1;const cs=[0,1,2,3,4,5].map(i=>c>>5*(5-i)&31);return hr+'1'+[...d,...cs].map(x=>B32[x]).join('')}
function bechDecode(s,hr){s=String(s).trim().toLowerCase();const i=s.lastIndexOf('1');if(s.slice(0,i)!==hr)return null;
 const d=[...s.slice(i+1)].map(c=>B32.indexOf(c));if(d.some(x=>x<0)||polymod([...hrpX(hr),...d])!==1)return null;const b=conv(d.slice(0,-6),5,8,false);return b&&b.length===32?hex(b):null}
const nsecEncode=h=>bechEncode('nsec',h),nsecDecode=s=>bechDecode(s,'nsec');
/* NIP-06: frase di recupero (BIP39) -> chiave Nostr, percorso m/44'/1237'/0'/0/0 */
async function hmac512(key,data){const k=await crypto.subtle.importKey('raw',key,{name:'HMAC',hash:'SHA-512'},false,['sign']);return new Uint8Array(await crypto.subtle.sign('HMAC',k,data))}
async function seedToSec(words,pass=''){
 const m=enc.encode(String(words).normalize('NFKD').trim().toLowerCase().split(/\s+/).join(' '));
 const k=await crypto.subtle.importKey('raw',m,'PBKDF2',false,['deriveBits']);
 const seed=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-512',salt:enc.encode('mnemonic'+String(pass).normalize('NFKD')),iterations:2048},k,512));
 let I=await hmac512(enc.encode('Bitcoin seed'),seed),key=big(I.slice(0,32)),cc=I.slice(32);
 for(const [i,hard] of [[44,1],[1237,1],[0,1],[0,0],[0,0]]){
  const idx=(hard?0x80000000:0)+i,ib=new Uint8Array([idx>>>24&255,idx>>>16&255,idx>>>8&255,idx&255]);
  let data;if(hard)data=cat(new Uint8Array([0]),b32(key),ib);else{const [x,y]=aff(mul(key));data=cat(new Uint8Array([y&1n?3:2]),b32(x),ib)}
  I=await hmac512(cc,data);key=mod(big(I.slice(0,32))+key,N);cc=I.slice(32)}
 return hex(b32(key));
}
async function eventId(ev){return hex(await sha(enc.encode(JSON.stringify([0,ev.pubkey,ev.created_at,ev.kind,ev.tags,ev.content]))))}
G.NOS={nsecEncode,nsecDecode,seedToSec,npubEncode,npubDecode,eventId,newKey,pubFromSec,sign,finish,query,publish,hex,unhex};
})(typeof window!=='undefined'?window:globalThis);
