import {Aes128Gcm,CipherSuite,HkdfSha256} from '@hpke/core';
import {DhkemX25519HkdfSha256} from '@hpke/dhkem-x25519';
import {createCipheriv,createDecipheriv,randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {canonical} from '../seam.mjs';
import {loadHttpcCoreWasm} from '../core_wasm.mjs';
const hpke=new CipherSuite({kem:new DhkemX25519HkdfSha256(),kdf:new HkdfSha256(),aead:new Aes128Gcm()});
const info=Buffer.from('httpc.conjugate.request.v1'),label=Buffer.from('httpc.conjugate.response.v1');
export const REQUEST_PLAIN=4096,RESPONSE_PLAIN=16384,REQUEST_BYTES=32+REQUEST_PLAIN+16,RESPONSE_BYTES=12+RESPONSE_PLAIN+16;
export const digest=b=>createHash('sha256').update(b).digest();
export const hash=b=>digest(b).toString('hex');
export const generateEnvelopeKey=()=>hpke.kem.generateKeyPair();
function frame(x,size){
  const b=Buffer.from(canonical(x));if(b.length>size-4)throw Error('frame capacity');
  const out=randomBytes(size);out.writeUInt32BE(b.length);b.copy(out,4);return out;
}
function unframe(b,size){
  b=Buffer.from(b);if(b.length!==size)throw Error('frame size');
  const n=b.readUInt32BE();if(n>size-4)throw Error('frame length');
  const raw=new TextDecoder('utf-8',{fatal:true}).decode(b.subarray(4,4+n)),x=JSON.parse(raw);
  if(canonical(x)!==raw)throw Error('noncanonical frame');return x;
}
function responseOpen(key,wire,aad){
  if(wire.length!==RESPONSE_BYTES)throw Error('response size');
  const dec=createDecipheriv('aes-256-gcm',key,wire.subarray(0,12));dec.setAAD(aad);dec.setAuthTag(wire.subarray(-16));
  return unframe(Buffer.concat([dec.update(wire.subarray(12,-16)),dec.final()]),RESPONSE_PLAIN);
}
export async function encapsulate(publicKey,request){
  const ctx=await hpke.createSenderContext({recipientPublicKey:publicKey,info});
  const ct=await ctx.seal(frame(request,REQUEST_PLAIN));
  const wire=Buffer.concat([Buffer.from(ctx.enc),Buffer.from(ct)]),key=Buffer.from(await ctx.export(label,32)),aad=digest(wire);
  let used=false;
  return {wire,open(response){if(used)throw Error('response context consumed');used=true;try{return responseOpen(key,response,aad);}finally{key.fill(0);}}};
}
export async function decapsulate(privateKey,wire){
  if(wire.length!==REQUEST_BYTES)throw Error('request size');
  const ctx=await hpke.createRecipientContext({recipientKey:privateKey,enc:wire.subarray(0,32),info});
  const request=unframe(await ctx.open(wire.subarray(32)),REQUEST_PLAIN);
  const key=Buffer.from(await ctx.export(label,32)),aad=digest(wire);
  let used=false;
  return {request,seal(response){
    if(used)throw Error('response context consumed');used=true;
    try{const nonce=randomBytes(12),enc=createCipheriv('aes-256-gcm',key,nonce);enc.setAAD(aad);
      return Buffer.concat([nonce,enc.update(frame(response,RESPONSE_PLAIN)),enc.final(),enc.getAuthTag()]);
    }finally{key.fill(0);}
  }};
}
export const exportEnvelopePublic=async key=>Buffer.from(await hpke.kem.serializePublicKey(key)).toString('base64url');
export const exportEnvelopePrivate=async key=>Buffer.from(await hpke.kem.serializePrivateKey(key)).toString('base64url');
export const importEnvelopePublic=key=>hpke.kem.deserializePublicKey(Uint8Array.from(Buffer.from(key,'base64url')));
export const importEnvelopePrivate=key=>hpke.kem.deserializePrivateKey(Uint8Array.from(Buffer.from(key,'base64url')));

export const DAAT20_BYTES=20;
export const HWM1_SL2_BYTES=88;
export const COMPACT_CONJUGATE_SEAM_BYTES=DAAT20_BYTES+HWM1_SL2_BYTES;
export const SL2_PRIME=65521;
export const MAGIC_DAAT20=0xda02;
export const MAGIC_HWM1=0x314d5748;
export const DEFAULT_DAAT_K0=0x7012cafe2026a5a5n;
export const DEFAULT_DAAT_K1=0x9e3779b97f4a7c15n;
export const DEFAULT_HWM1_SIP_KEY=Buffer.from('HTTPCHWM1SL22026','utf8');

const MASK64=0xffffffffffffffffn;

export function siphash24_128(message,key=DEFAULT_HWM1_SIP_KEY){
  const msg=Buffer.isBuffer(message)?message:Buffer.from(message);
  const k=Buffer.isBuffer(key)?key:Buffer.from(key);
  if(k.length!==16)throw new RangeError('SipHash-2-4-128 key must be 16 bytes');
  const core=loadHttpcCoreWasm();
  if(msg.length>core.ioCap)throw new RangeError('SipHash-2-4-128 message exceeds core ioCap');
  core.sipKeyView.set(k,0);
  core.ioView.set(msg,0);
  if(core.ex.httpc_siphash24_128(msg.length)!==0)throw new Error('httpc_siphash24_128 failed');
  return Buffer.from(core.auxView.subarray(0,16));
}

export function arxMix64(x,k){
  const core=loadHttpcCoreWasm();
  return BigInt.asUintN(64,core.ex.httpc_arx_mix64(BigInt(x)&MASK64,BigInt(k)&MASK64));
}

export function arxMac32(k0,k1,pay56,tag8){
  const core=loadHttpcCoreWasm();
  return core.ex.httpc_arx_mac32(BigInt(k0)&MASK64,BigInt(k1)&MASK64,BigInt(pay56)&0x00ffffffffffffffn,tag8&0xff)>>>0;
}

export function sealDaat20(
  {tag=0,arity=1,refId=0,epoch=0,relCode=0}={},
  {k0=DEFAULT_DAAT_K0,k1=DEFAULT_DAAT_K1}={}
){
  const core=loadHttpcCoreWasm();
  if(core.ex.httpc_daat20_seal(tag&0xff,arity&0xff,refId>>>0,epoch>>>0,relCode>>>0,BigInt(k0)&MASK64,BigInt(k1)&MASK64)!==0){
    throw new Error('httpc_daat20_seal failed');
  }
  return Buffer.from(core.daatView);
}

export function readDaat20(frame){
  if(!(frame instanceof Uint8Array)||frame.byteLength!==DAAT20_BYTES)return null;
  const buf=Buffer.from(frame.buffer,frame.byteOffset,frame.byteLength);
  const magic=buf.readUInt16LE(0);
  if(magic!==MAGIC_DAAT20)return null;
  return {
    magic,
    tag:buf.readUInt8(2),
    arity:buf.readUInt8(3),
    refId:buf.readUInt32LE(4),
    epoch:buf.readUInt32LE(8),
    relCode:buf.readUInt32LE(12),
    mac32:buf.readUInt32LE(16)
  };
}

export function verifyDaat20(frame,{k0=DEFAULT_DAAT_K0,k1=DEFAULT_DAAT_K1}={}){
  if(!(frame instanceof Uint8Array)||frame.byteLength!==DAAT20_BYTES){
    return {ok:false,status:'nonconforming_peer',reason:'daat20_length_mismatch',frame:null};
  }
  const core=loadHttpcCoreWasm();
  const buf=Buffer.from(frame.buffer,frame.byteOffset,frame.byteLength);
  core.daatView.set(buf,0);
  const rc=core.ex.httpc_daat20_verify(BigInt(k0)&MASK64,BigInt(k1)&MASK64);
  if(rc===-1){
    return {ok:false,status:'altered',reason:'daat20_magic_mismatch',frame:null};
  }
  const parsed=readDaat20(buf);
  if(rc!==0){
    return {ok:false,status:'altered',reason:'daat20_mac32_mismatch',frame:parsed};
  }
  return {ok:true,status:'verified',reason:'ok',frame:parsed};
}

export function sl2DetModP(a,b,c,d){
  const core=loadHttpcCoreWasm();
  return core.ex.httpc_sl2_det_mod_p(a|0,b|0,c|0,d|0)>>>0;
}

export function initHwm1Sl2(
  {signedEpoch=0,sl2Q=1,sl2P=0,sl2A=1,sl2B=1,sl2C=0,sl2D=1,policyU64=0n,waveId=0n,stateRoot}={},
  {sipKey=DEFAULT_HWM1_SIP_KEY,k0=DEFAULT_DAAT_K0,k1=DEFAULT_DAAT_K1}={}
){
  const k=Buffer.isBuffer(sipKey)?sipKey:Buffer.from(sipKey);
  if(k.length!==16)throw new RangeError('SipHash-2-4-128 key must be 16 bytes');
  const core=loadHttpcCoreWasm();
  core.sipKeyView.set(k,0);
  let hasRoot=0;
  if(stateRoot!==undefined){
    const sr=Buffer.from(stateRoot);
    if(sr.length!==32)throw new RangeError('stateRoot must be 32 bytes');
    core.rootView.set(sr,0);
    hasRoot=1;
  }
  const rc=core.ex.httpc_hwm1_sl2_init(
    signedEpoch|0,sl2Q|0,sl2P|0,sl2A|0,sl2B|0,sl2C|0,sl2D|0,
    BigInt(policyU64)&MASK64,BigInt(waveId)&MASK64,hasRoot,
    BigInt(k0)&MASK64,BigInt(k1)&MASK64
  );
  if(rc!==0)throw new RangeError('SL(2, Z/65521Z) requires ad - bc == 1 mod 65521');
  return Buffer.from(core.hwm1View);
}

export function stepHwm1Sl2(
  frame,
  forward=true,
  {sipKey=DEFAULT_HWM1_SIP_KEY,k0=DEFAULT_DAAT_K0,k1=DEFAULT_DAAT_K1,nextStateRoot}={}
){
  if(!(frame instanceof Uint8Array)||frame.byteLength!==HWM1_SL2_BYTES){
    throw new RangeError('SsHwm1Sl2_88 must be 88 bytes');
  }
  const k=Buffer.isBuffer(sipKey)?sipKey:Buffer.from(sipKey);
  if(k.length!==16)throw new RangeError('SipHash-2-4-128 key must be 16 bytes');
  const core=loadHttpcCoreWasm();
  core.sipKeyView.set(k,0);
  core.hwm1View.set(frame,0);
  let hasNextRoot=0;
  if(nextStateRoot!==undefined){
    const sr=Buffer.from(nextStateRoot);
    if(sr.length!==32)throw new RangeError('stateRoot must be 32 bytes');
    core.rootView.set(sr,0);
    hasNextRoot=1;
  }
  if(core.ex.httpc_hwm1_sl2_step(forward?1:0,hasNextRoot,BigInt(k0)&MASK64,BigInt(k1)&MASK64)!==0){
    throw new Error('httpc_hwm1_sl2_step failed');
  }
  return Buffer.from(core.hwm1View);
}

export function readHwm1Sl2(frame){
  if(!(frame instanceof Uint8Array)||frame.byteLength!==HWM1_SL2_BYTES)return null;
  const buf=Buffer.from(frame.buffer,frame.byteOffset,frame.byteLength);
  if(buf.readUInt32LE(0)!==MAGIC_HWM1)return null;
  return {
    signedEpoch:buf.readInt32LE(4),
    sl2Q:buf.readUInt16LE(8),
    sl2P:buf.readUInt16LE(10),
    sl2A:buf.readUInt16LE(12),
    sl2B:buf.readUInt16LE(14),
    sl2C:buf.readUInt16LE(16),
    sl2D:buf.readUInt16LE(18),
    mac32:buf.readUInt32LE(20),
    policyU64:buf.readBigUInt64LE(24),
    waveId:buf.readBigUInt64LE(32),
    stateRoot:Buffer.from(buf.subarray(40,72)),
    siphash128:Buffer.from(buf.subarray(72,88))
  };
}

export function verifyHwm1Sl2(
  frame,
  {sipKey=DEFAULT_HWM1_SIP_KEY,k0=DEFAULT_DAAT_K0,k1=DEFAULT_DAAT_K1}={}
){
  if(!(frame instanceof Uint8Array)||frame.byteLength!==HWM1_SL2_BYTES){
    return {ok:false,status:'nonconforming_peer',reason:'hwm1_sl2_length_mismatch',frame:null};
  }
  const k=Buffer.isBuffer(sipKey)?sipKey:Buffer.from(sipKey);
  if(k.length!==16)throw new RangeError('SipHash-2-4-128 key must be 16 bytes');
  const core=loadHttpcCoreWasm();
  const buf=Buffer.from(frame.buffer,frame.byteOffset,frame.byteLength);
  core.sipKeyView.set(k,0);
  core.hwm1View.set(buf,0);
  const rc=core.ex.httpc_hwm1_sl2_verify(BigInt(k0)&MASK64,BigInt(k1)&MASK64);
  if(rc===-1)return {ok:false,status:'altered',reason:'hwm1_sl2_magic_mismatch',frame:null};
  const f=readHwm1Sl2(buf);
  if(rc===-2)return {ok:false,status:'altered',reason:'hwm1_sl2_siphash128_mismatch',frame:f};
  if(rc===-3)return {ok:false,status:'altered',reason:'hwm1_sl2_field_range_violation',frame:f};
  if(rc===-4)return {ok:false,status:'altered',reason:'hwm1_sl2_determinant_violation',frame:f};
  if(rc===-5)return {ok:false,status:'altered',reason:'hwm1_sl2_mac32_mismatch',frame:f};
  if(rc!==0)return {ok:false,status:'altered',reason:'hwm1_sl2_verify_failed',frame:f};
  return {ok:true,status:'verified',reason:'ok',frame:f};
}

export function sealCompactConjugate(
  payload,
  {
    shardId=0,
    signedEpoch=0,
    sl2Q=1,
    sl2P=0,
    sl2A=1,
    sl2B=1,
    sl2C=0,
    sl2D=1,
    policyU64=0n,
    waveId=0n,
    tag=0x43,
    arity=1,
    sipKey=DEFAULT_HWM1_SIP_KEY,
    k0=DEFAULT_DAAT_K0,
    k1=DEFAULT_DAAT_K1
  }={}
){
  const isBinary=payload instanceof Uint8Array;
  const body=isBinary?Buffer.from(payload):Buffer.from(canonical(payload),'utf8');
  const frameTag=isBinary?(tag|0x80):(tag&0x7f);
  const daat=sealDaat20({
    tag:frameTag,
    arity,
    refId:shardId>>>0,
    epoch:(signedEpoch>>>0),
    relCode:body.length>>>0
  },{k0,k1});
  const prefix=Buffer.concat([body,daat]);
  const stateRoot=digest(prefix);
  const hwm1=initHwm1Sl2({
    signedEpoch,sl2Q,sl2P,sl2A,sl2B,sl2C,sl2D,policyU64,waveId,stateRoot
  },{sipKey,k0,k1});
  return Buffer.concat([prefix,hwm1]);
}

export function openCompactConjugate(
  wire,
  {
    expectedShardId=null,
    expectedSignedEpoch=null,
    sipKey=DEFAULT_HWM1_SIP_KEY,
    k0=DEFAULT_DAAT_K0,
    k1=DEFAULT_DAAT_K1
  }={}
){
  if(!(wire instanceof Uint8Array)||wire.byteLength<COMPACT_CONJUGATE_SEAM_BYTES){
    return {ok:false,status:'nonconforming_peer',reason:'compact_frame_too_short',payload:null,daat:null,hwm1:null};
  }
  const buf=Buffer.from(wire.buffer,wire.byteOffset,wire.byteLength);
  const bodyEnd=buf.length-COMPACT_CONJUGATE_SEAM_BYTES;
  const daatSlice=buf.subarray(bodyEnd,bodyEnd+DAAT20_BYTES);
  const hwm1Slice=buf.subarray(bodyEnd+DAAT20_BYTES);
  const daatRes=verifyDaat20(daatSlice,{k0,k1});
  if(!daatRes.ok){
    return {ok:false,status:daatRes.status,reason:daatRes.reason,payload:null,daat:daatRes.frame,hwm1:null};
  }
  const hwm1Res=verifyHwm1Sl2(hwm1Slice,{sipKey,k0,k1});
  if(!hwm1Res.ok){
    return {ok:false,status:hwm1Res.status,reason:hwm1Res.reason,payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
  if(daatRes.frame.relCode!==bodyEnd){
    return {ok:false,status:'altered',reason:'compact_intermediate_egress_mismatch',payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
  if(daatRes.frame.epoch!==(hwm1Res.frame.signedEpoch>>>0)){
    return {ok:false,status:'altered',reason:'compact_epoch_cross_mismatch',payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
  if(expectedShardId!==null&&daatRes.frame.refId!==(expectedShardId>>>0)){
    return {ok:false,status:'state_mismatch',reason:'compact_shard_mismatch',payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
  if(expectedSignedEpoch!==null&&hwm1Res.frame.signedEpoch!==(expectedSignedEpoch|0)){
    return {ok:false,status:'state_mismatch',reason:'compact_signed_epoch_mismatch',payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
  const expectedRoot=digest(buf.subarray(0,bodyEnd+DAAT20_BYTES));
  if(!timingSafeEqual(expectedRoot,hwm1Res.frame.stateRoot)){
    return {ok:false,status:'altered',reason:'compact_state_root_mismatch',payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
  const bodySlice=buf.subarray(0,bodyEnd);
  if((daatRes.frame.tag&0x80)!==0){
    return {ok:true,status:'verified',reason:'ok',payload:Buffer.from(bodySlice),daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
  try{
    const raw=new TextDecoder('utf-8',{fatal:true}).decode(bodySlice);
    const parsed=JSON.parse(raw);
    if(canonical(parsed)!==raw){
      return {ok:false,status:'altered',reason:'compact_noncanonical_json',payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
    }
    return {ok:true,status:'verified',reason:'ok',payload:parsed,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }catch{
    return {ok:false,status:'altered',reason:'compact_invalid_json',payload:null,daat:daatRes.frame,hwm1:hwm1Res.frame};
  }
}
