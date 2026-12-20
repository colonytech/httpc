import https from 'node:https';
import http from 'node:http';
import tls from 'node:tls';
import net from 'node:net';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {createPublicKey,createHash,timingSafeEqual} from 'node:crypto';
import {canonical} from '../seam.mjs';
import {loadHttpcCoreWasm} from '../core_wasm.mjs';
import {
  DAAT20_BYTES,
  HWM1_SL2_BYTES,
  DEFAULT_DAAT_K0,
  DEFAULT_DAAT_K1,
  DEFAULT_HWM1_SIP_KEY,
  sealDaat20,
  verifyDaat20,
  initHwm1Sl2,
  stepHwm1Sl2,
  verifyHwm1Sl2
} from '../conjugate/envelope.mjs';
import {validateTrust,issueReceipt,COMPACT_CONTENT_TYPE,sealProtocolCompact,openProtocolCompact} from './protocol.mjs';
const LIMIT=256*1024, WAIT=15000;
const error=s=>new Error(s);
function options(c){
  return {key:readFileSync(c.key),cert:readFileSync(c.cert),minVersion:'TLSv1.3'};
}
function send(res,status,payload){
  const b=canonical(payload);res.writeHead(status,{'content-type':'application/json','content-length':Buffer.byteLength(b),'cache-control':'no-store','connection':'close'});res.end(b);
}
function sendCompact(res,status,payload,compactOpts={}){
  const b=sealProtocolCompact(payload,compactOpts);
  res.writeHead(status,{'content-type':COMPACT_CONTENT_TYPE,'content-length':b.length,'cache-control':'no-store','connection':'close'});
  res.end(b);
}
async function readRawBody(req){
  const chunks=[];let n=0;
  for await(const chunk of req){n+=chunk.length;if(n>LIMIT)throw error('body limit');chunks.push(chunk);}
  return Buffer.concat(chunks,n);
}
async function readBody(req){
  const raw=await readRawBody(req);
  const text=new TextDecoder('utf-8',{fatal:true}).decode(raw);
  const p=JSON.parse(text);if(canonical(p)!==text)throw error('noncanonical request');
  return p;
}
export function createGateway(c,{onRequest=()=>{}}={}){
  const trust=validateTrust(c.trust),privateKey=readFileSync(c.receipt_key);
  if(!createPublicKey(privateKey).export({type:'spki',format:'der'}).equals(createPublicKey(trust.receipt_public_key).export({type:'spki',format:'der'})))throw error('receipt key mismatch');
  mkdirSync(c.replay_dir,{recursive:true,mode:0o700});
  const claimNonce=n=>writeFileSync(join(c.replay_dir,n),String(Date.now()),{flag:'wx',mode:0o600,flush:true});
  const s=https.createServer({...options(c),requestTimeout:WAIT,headersTimeout:WAIT,maxHeaderSize:8192},async(req,res)=>{
    const ct=req.headers['content-type'];
    const isJson=ct==='application/json';
    const isCompact=c.allow_compact_framing!==false&&ct===COMPACT_CONTENT_TYPE;
    if(req.method!=='POST'||req.url!=='/v1/compute'||(!isJson&&!isCompact)||
      ['forwarded','x-forwarded-for','x-real-ip','via'].some(k=>k in req.headers)){
      send(res,400,{error:'invalid request route'});return;
    }
    try{
      onRequest({peer:req.socket.remoteAddress,tls:req.socket.getProtocol(),forwarded:false,compact:isCompact});
      if(isCompact){
        const raw=await readRawBody(req);
        const opened=openProtocolCompact(raw,c.compact_options||{});
        const receipt=issueReceipt(opened.payload,trust,privateKey,claimNonce);
        sendCompact(res,200,receipt,{
          ...(c.compact_options||{}),
          shardId:opened.daat.refId,
          signedEpoch:(opened.hwm1.signedEpoch+1)|0
        });
      }else{
        const r=await readBody(req);
        send(res,200,issueReceipt(r,trust,privateKey,claimNonce));
      }
    }catch(e){if(!res.destroyed&&!res.headersSent)send(res,e.code==='EEXIST'?409:403,{error:e.code==='EEXIST'?'replay':'request rejected'});}
  });
  s.maxConnections=128;s.setTimeout(WAIT,socket=>socket.destroy());
  return s;
}
export function createRelay(c,{onConnect=()=>{}}={}){
  if(!Number.isInteger(c.gateway_port)||c.gateway_port<1||c.gateway_port>65535)throw error('invalid fixed gateway port');
  const s=https.createServer({...options(c),requestTimeout:WAIT,headersTimeout:WAIT,maxHeaderSize:8192},(_req,res)=>send(res,405,{error:'CONNECT required'}));
  s.maxConnections=128;s.setTimeout(WAIT,socket=>socket.destroy());
  s.on('connect',(req,client,head)=>{
    if(req.url!==c.route||head.length){client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');return;}
    onConnect({peer:client.remoteAddress,route:req.url,tls:client.getProtocol()});
    const upstream=net.connect({host:c.gateway_host,port:c.gateway_port,...(c.source_address?{localAddress:c.source_address}:{})});
    let established=false,bytes=0;
    const timer=setTimeout(()=>{client.destroy();upstream.destroy();},WAIT);timer.unref();
    const stop=()=>{clearTimeout(timer);client.destroy();upstream.destroy();};
    client.on('error',stop);upstream.on('error',()=>{if(!established&&!client.destroyed)client.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');else stop();});
    client.on('close',stop);upstream.on('close',stop);
    client.setTimeout(WAIT,stop);upstream.setTimeout(WAIT,stop);
    upstream.on('connect',()=>{
      established=true;client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      for(const stream of [client,upstream])stream.on('data',b=>{bytes+=b.length;if(bytes>4*LIMIT)stop();});
      client.pipe(upstream);upstream.pipe(client);
    });
  });
  return s;
}
export async function submit(c,request,opts={}){
  const useCompact=Boolean(opts.compact??c.compact_framing);
  const compactOpts={...(c.compact_options||{}),...(opts.compactOptions||{})};
  const body=useCompact?sealProtocolCompact(request,compactOpts):Buffer.from(canonical(request),'utf8');
  if(body.length>LIMIT)throw error('request too large');
  const outer=await new Promise((resolve,reject)=>{
    const r=https.request({hostname:c.relay_host,port:c.relay_port,servername:c.relay_name,ca:readFileSync(c.relay_ca),
      minVersion:'TLSv1.3',method:'CONNECT',path:c.route,agent:false});
    r.setTimeout(WAIT,()=>r.destroy(error('relay timeout')));r.on('error',reject);
    r.on('connect',(res,socket,head)=>{if(res.statusCode!==200||head.length){socket.destroy();reject(error('relay refused'));}else resolve(socket);});r.end();
  });
  let inner;
  try{
    inner=await new Promise((resolve,reject)=>{
      const s=tls.connect({socket:outer,servername:c.gateway_name,ca:readFileSync(c.gateway_ca),minVersion:'TLSv1.3',rejectUnauthorized:true},()=>resolve(s));
      s.setTimeout(WAIT,()=>s.destroy(error('gateway timeout')));s.on('error',reject);
    });
    return await new Promise((resolve,reject)=>{
      const agent=new http.Agent({keepAlive:false,maxSockets:1});agent.createConnection=()=>inner;
      const r=http.request({host:c.gateway_name,path:'/v1/compute',method:'POST',agent,
        headers:{'content-type':useCompact?COMPACT_CONTENT_TYPE:'application/json','content-length':body.length,'connection':'close'}},async res=>{
        try{
          if(useCompact&&res.headers['content-type']===COMPACT_CONTENT_TYPE){
            const rawResp=await readRawBody(res);
            const opened=openProtocolCompact(rawResp,compactOpts);
            resolve({status:res.statusCode,payload:opened.payload,compact:{daat:opened.daat,hwm1:opened.hwm1}});
          }else{
            const b=await readBody(res);
            resolve({status:res.statusCode,payload:b});
          }
        }catch(e){reject(e);}finally{agent.destroy();}
      });
      r.on('error',reject);r.setTimeout(WAIT,()=>r.destroy(error('response timeout')));r.end(body);
    });
  }finally{inner?.destroy();outer.destroy();}
}

export const MAGIC_TUNNEL_N2=0x324e5453; // "STN2" LE
export const TUNNEL_N2_HEADER_BYTES=32;
export const TUNNEL_N2_ENTRY_BYTES=24;
const MASK64=0xffffffffffffffffn;

export const tunnelN2PacketBytes=deltaCount=>
  TUNNEL_N2_HEADER_BYTES+(deltaCount>>>0)*TUNNEL_N2_ENTRY_BYTES+DAAT20_BYTES+HWM1_SL2_BYTES;

export function packTunnelN2(
  baseSlab,
  curSlab,
  {
    baseEpoch=0n,
    shardId=0,
    waveEnv=null,
    sipKey=DEFAULT_HWM1_SIP_KEY,
    k0=DEFAULT_DAAT_K0,
    k1=DEFAULT_DAAT_K1
  }={}
){
  if(!(baseSlab instanceof Uint8Array)||!(curSlab instanceof Uint8Array)||
     baseSlab.byteLength!==curSlab.byteLength||(baseSlab.byteLength&15)!==0){
    throw new RangeError('T-N2 slabs must be Uint8Arrays of equal 16-byte-multiple length');
  }
  const bBuf=Buffer.from(baseSlab.buffer,baseSlab.byteOffset,baseSlab.byteLength);
  const cBuf=Buffer.from(curSlab.buffer,curSlab.byteOffset,curSlab.byteLength);
  const totalParticles=bBuf.length>>>4;
  const core=loadHttpcCoreWasm();
  const idxs=[],dlos=[],dhis=[];
  for(let base=0;base<totalParticles;base+=core.slabMaxParts){
    const count=Math.min(core.slabMaxParts,totalParticles-base);
    const byteOff=base*16,byteLen=count*16;
    core.slabAView.set(bBuf.subarray(byteOff,byteOff+byteLen),0);
    core.slabBView.set(cBuf.subarray(byteOff,byteOff+byteLen),0);
    const changed=core.ex.httpc_tn2_xor_slab(count);
    if(changed<0)throw new Error('httpc_tn2_xor_slab failed');
    if(changed>0){
      const xorDv=new DataView(core.slabAView.buffer,core.slabAView.byteOffset,byteLen);
      for(let i=0;i<count;i++){
        const off=i*16;
        const dlo=xorDv.getBigUint64(off,true);
        const dhi=xorDv.getBigUint64(off+8,true);
        if((dlo|dhi)!==0n){
          idxs.push(base+i);
          dlos.push(dlo);
          dhis.push(dhi);
        }
      }
    }
  }
  const deltaCount=idxs.length;
  const bodyLen=TUNNEL_N2_HEADER_BYTES+deltaCount*TUNNEL_N2_ENTRY_BYTES;
  const packet=Buffer.alloc(bodyLen+DAAT20_BYTES+HWM1_SL2_BYTES);
  packet.writeUInt32LE(MAGIC_TUNNEL_N2,0);
  packet.writeUInt32LE(0,4);
  packet.writeBigUInt64LE(BigInt(baseEpoch)&MASK64,8);
  packet.writeUInt32LE(totalParticles>>>0,16);
  packet.writeUInt32LE(deltaCount>>>0,20);
  packet.writeUInt32LE(shardId>>>0,24);
  packet.writeUInt32LE(0,28);
  for(let i=0;i<deltaCount;i++){
    const o=TUNNEL_N2_HEADER_BYTES+i*TUNNEL_N2_ENTRY_BYTES;
    packet.writeUInt32LE(idxs[i]>>>0,o);
    packet.writeUInt32LE(0,o+4);
    packet.writeBigUInt64LE(dlos[i],o+8);
    packet.writeBigUInt64LE(dhis[i],o+16);
  }
  const epoch32=Number(BigInt(baseEpoch)&0xffffffffn)>>>0;
  const daat=sealDaat20({
    tag:2,
    arity:1,
    refId:shardId>>>0,
    epoch:epoch32,
    relCode:deltaCount>>>0
  },{k0,k1});
  daat.copy(packet,bodyLen);
  const root=createHash('sha256').update(packet.subarray(0,bodyLen+DAAT20_BYTES)).digest();
  const seedWave=waveEnv??initHwm1Sl2({signedEpoch:epoch32,waveId:BigInt(shardId>>>0)},{sipKey,k0,k1});
  const nextWaveEnv=stepHwm1Sl2(seedWave,true,{sipKey,k0,k1,nextStateRoot:root});
  nextWaveEnv.copy(packet,bodyLen+DAAT20_BYTES);
  return {
    packet,
    nextWaveEnv,
    deltaCount,
    totalParticles,
    wireBytes:packet.length,
    rawSlabBytes:bBuf.length
  };
}

export function applyTunnelN2(
  packet,
  targetSlab,
  {
    sipKey=DEFAULT_HWM1_SIP_KEY,
    k0=DEFAULT_DAAT_K0,
    k1=DEFAULT_DAAT_K1
  }={}
){
  if(!(targetSlab instanceof Uint8Array)||(targetSlab.byteLength&15)!==0){
    return {ok:false,status:'nonconforming_peer',reason:'invalid_target_slab_alignment',deltaCount:0};
  }
  if(!(packet instanceof Uint8Array)||packet.byteLength<TUNNEL_N2_HEADER_BYTES+DAAT20_BYTES+HWM1_SL2_BYTES){
    return {ok:false,status:'nonconforming_peer',reason:'tunnel_n2_packet_too_short',deltaCount:0};
  }
  const pkt=Buffer.from(packet.buffer,packet.byteOffset,packet.byteLength);
  const slab=Buffer.from(targetSlab.buffer,targetSlab.byteOffset,targetSlab.byteLength);
  const seamStart=pkt.length-(DAAT20_BYTES+HWM1_SL2_BYTES);
  const daatSlice=pkt.subarray(seamStart,seamStart+DAAT20_BYTES);
  const waveSlice=pkt.subarray(seamStart+DAAT20_BYTES);
  const daatRes=verifyDaat20(daatSlice,{k0,k1});
  if(!daatRes.ok){
    return {ok:false,status:daatRes.status,reason:daatRes.reason,deltaCount:0};
  }
  const waveRes=verifyHwm1Sl2(waveSlice,{sipKey,k0,k1});
  if(!waveRes.ok){
    return {ok:false,status:waveRes.status,reason:waveRes.reason,deltaCount:0};
  }
  const expectedRoot=createHash('sha256').update(pkt.subarray(0,seamStart+DAAT20_BYTES)).digest();
  if(!timingSafeEqual(expectedRoot,waveRes.frame.stateRoot)){
    return {ok:false,status:'altered',reason:'tunnel_n2_state_root_mismatch',deltaCount:0};
  }
  if(pkt.readUInt32LE(0)!==MAGIC_TUNNEL_N2){
    return {ok:false,status:'altered',reason:'tunnel_n2_magic_mismatch',deltaCount:0};
  }
  if(pkt.readUInt32LE(4)!==0||pkt.readUInt32LE(28)!==0){
    return {ok:false,status:'altered',reason:'tunnel_n2_header_reserved_nonzero',deltaCount:0};
  }
  const baseEpoch=pkt.readBigUInt64LE(8);
  const totalParticles=pkt.readUInt32LE(16);
  const deltaCount=pkt.readUInt32LE(20);
  const shardId=pkt.readUInt32LE(24);
  const bodyLen=TUNNEL_N2_HEADER_BYTES+deltaCount*TUNNEL_N2_ENTRY_BYTES;
  if(bodyLen!==seamStart){
    return {ok:false,status:'altered',reason:'tunnel_n2_packet_length_mismatch',deltaCount:0};
  }
  if(daatRes.frame.tag!==2||daatRes.frame.refId!==shardId||daatRes.frame.relCode!==deltaCount||
     daatRes.frame.epoch!==Number(baseEpoch&0xffffffffn)>>>0){
    return {ok:false,status:'altered',reason:'tunnel_n2_daat20_header_mismatch',deltaCount:0};
  }
  if(totalParticles!==(slab.length>>>4)){
    return {ok:false,status:'state_mismatch',reason:'tunnel_n2_particle_count_mismatch',deltaCount:0};
  }
  let prevIdx=-1;
  for(let i=0;i<deltaCount;i++){
    const o=TUNNEL_N2_HEADER_BYTES+i*TUNNEL_N2_ENTRY_BYTES;
    const idx=pkt.readUInt32LE(o);
    const res=pkt.readUInt32LE(o+4);
    if(idx>=totalParticles||res!==0||idx<=prevIdx){
      return {ok:false,status:'altered',reason:'tunnel_n2_entry_bounds_or_order_violation',deltaCount:0};
    }
    prevIdx=idx;
  }
  for(let i=0;i<deltaCount;i++){
    const o=TUNNEL_N2_HEADER_BYTES+i*TUNNEL_N2_ENTRY_BYTES;
    const so=pkt.readUInt32LE(o)*16;
    slab.writeBigUInt64LE(slab.readBigUInt64LE(so)^pkt.readBigUInt64LE(o+8),so);
    slab.writeBigUInt64LE(slab.readBigUInt64LE(so+8)^pkt.readBigUInt64LE(o+16),so+8);
  }
  return {
    ok:true,
    status:'verified',
    reason:'ok',
    deltaCount,
    shardId,
    baseEpoch,
    daat:daatRes.frame,
    wave:waveRes.frame
  };
}

export function frameTunnelN2Stream(packet){
  const pkt=Buffer.from(packet);
  if(pkt.length>4*LIMIT)throw error('tunnel packet exceeds limit');
  const framed=Buffer.alloc(4+pkt.length);
  framed.writeUInt32BE(pkt.length,0);
  pkt.copy(framed,4);
  return framed;
}

export async function readTunnelN2Stream(stream){
  const chunks=[];let n=0,expected=null;
  for await(const chunk of stream){
    chunks.push(chunk);n+=chunk.length;
    if(n>4*LIMIT+4)throw error('tunnel stream limit');
    if(expected===null&&n>=4){
      const hdr=Buffer.concat(chunks,4);
      expected=hdr.readUInt32BE(0);
      if(expected<TUNNEL_N2_HEADER_BYTES+DAAT20_BYTES+HWM1_SL2_BYTES||expected>4*LIMIT){
        throw error('invalid tunnel frame length');
      }
    }
    if(expected!==null&&n>=4+expected){
      const all=Buffer.concat(chunks,n);
      if(n!==4+expected)throw error('trailing intermediate egress bytes');
      return all.subarray(4,4+expected);
    }
  }
  throw error('truncated tunnel stream');
}
