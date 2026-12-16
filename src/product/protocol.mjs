import {createPublicKey,sign,verify,randomBytes} from 'node:crypto';
import {canonical} from '../seam.mjs';
import {preparePrimitive,verifyPrimitive,registerDecoder} from './torsion.mjs';
import {encode,decode,execute,inverseVerify,contract,sha} from './spine.mjs';
import {sealCompactConjugate,openCompactConjugate} from '../conjugate/envelope.mjs';
export const COMPACT_CONTENT_TYPE='application/vnd.httpc.compact+octet-stream';
const die=s=>{throw new Error(s);};
const eq=(a,b)=>canonical(a)===canonical(b);
const keys=(x,fields)=>x&&typeof x==='object'&&!Array.isArray(x)&&eq(Object.keys(x).sort(),fields.split(' ').sort());
const id=x=>typeof x==='string'&&/^[A-Za-z0-9._:-]{1,128}$/.test(x);
const b64=b=>b.toString('base64url');
const unb64=s=>{if(typeof s!=='string'||!/^[A-Za-z0-9_-]+$/.test(s))die('invalid base64');const b=Buffer.from(s,'base64url');if(b64(b)!==s)die('ambiguous base64');return b;};
const now=()=>Math.floor(Date.now()/1000);
const hashObj=x=>sha(canonical(x));
const signed=(domain,x)=>Buffer.from(domain+'\n'+canonical(x));
const publicFingerprint=k=>sha(createPublicKey(k).export({type:'spki',format:'der'}));
registerDecoder('httpc-aquarius-v1',decode,x=>x);
export function validateTrust(t){
  if(!keys(t,'audience receiver epoch quorum authorities receipt_public_key limits')||!keys(t.limits,'registers gates')||!Number.isInteger(t.limits.registers)||t.limits.registers<3||t.limits.registers>64||!Number.isInteger(t.limits.gates)||t.limits.gates<0||t.limits.gates>4096||!id(t.audience)||!id(t.receiver)||!id(t.epoch)||!Array.isArray(t.authorities)||t.authorities.length<2||t.authorities.length>6||
     !Number.isInteger(t.quorum)||t.quorum<2||t.quorum>t.authorities.length)die('invalid gateway trust');
  const ids=new Set(),fps=new Set();
  for(const a of t.authorities){
    if(!keys(a,'id public_key')||!id(a.id)||ids.has(a.id)||createPublicKey(a.public_key).asymmetricKeyType!=='ed25519')die('invalid authority');
    const f=publicFingerprint(a.public_key);if(fps.has(f))die('duplicate authority key');ids.add(a.id);fps.add(f);
  }
  if(createPublicKey(t.receipt_public_key).asymmetricKeyType!=='ed25519'||fps.has(publicFingerprint(t.receipt_public_key)))die('invalid receipt key');
  return t;
}
function primitiveArgs(r,t){
  return {bytes:unb64(r.wire),intended:r.intent,type:'httpc-aquarius-v1',audience:r.audience,
    policy:{at_least:{k:t.quorum,of:'active'}},authorityIds:t.authorities.map(a=>a.id),
    session:r.receiver,epoch:r.epoch,expires:r.expires,nonce:r.nonce};
}
function statement(r,t,at=now()){
  if(!keys(r,'version audience receiver epoch expires nonce intent wire trust_sha256 torsion_sha256 approvals')||r.version!=='httpc/1-aquarius'||
    r.audience!==t.audience||r.receiver!==t.receiver||r.epoch!==t.epoch||r.trust_sha256!==hashObj(t)||
    !Number.isSafeInteger(r.expires)||r.expires<=at||r.expires>at+300||
    typeof r.nonce!=='string'||!/^[a-f0-9]{32}$/.test(r.nonce))die('invalid or expired request context');
  const a=primitiveArgs(r,t),p=preparePrimitive(a);
  if(p.transcriptHash!==r.torsion_sha256)die('torsion binding mismatch');
  if(!encode(r.intent).equals(a.bytes))die('intent wire mismatch');
  if(r.intent.state.length>t.limits.registers||r.intent.gates.length>t.limits.gates)die('grant scope exceeded');
  const {approvals,...body}=r;
  return {a,p,body};
}
export function makeRequest(program,trust){
  validateTrust(trust);
  const r={version:'httpc/1-aquarius',audience:trust.audience,receiver:trust.receiver,epoch:trust.epoch,
    expires:now()+120,nonce:randomBytes(16).toString('hex'),intent:program,wire:b64(encode(program)),trust_sha256:hashObj(trust),torsion_sha256:'',approvals:[]};
  r.torsion_sha256=preparePrimitive(primitiveArgs(r,trust)).transcriptHash;
  return r;
}
export function approve(r,trust,authority,privateKey){
  validateTrust(trust);
  const {body}=statement(r,trust);
  const enrolled=trust.authorities.find(a=>a.id===authority);
  if(!enrolled||publicFingerprint(enrolled.public_key)!==publicFingerprint(privateKey))die('authority key mismatch');
  return {authority,signature:b64(sign(null,signed('httpc.authorization.v1',body),privateKey))};
}
function checkedApprovals(r,t,body){
  if(!Array.isArray(r.approvals)||r.approvals.length>t.authorities.length)die('invalid approvals');
  const seen=new Set();
  for(const v of r.approvals){
    if(!keys(v,'authority signature')||seen.has(v.authority))die('duplicate approval');
    const key=t.authorities.find(x=>x.id===v.authority);
    if(!key||!verify(null,signed('httpc.authorization.v1',body),key.public_key,unb64(v.signature)))die('invalid approval');
    seen.add(v.authority);
  }
  if(seen.size<t.quorum)die('quorum unsatisfied');
  return [...seen];
}
export function authorize(r,t){
  const {a,p,body}=statement(r,t);
  const seen=checkedApprovals(r,t,body);
  const proof=verifyPrimitive(a,seen,p.geometry);
  return {program:decode(a.bytes),proof,request_sha256:hashObj(body)};
}
export function issueReceipt(r,t,privateKey,claimNonce){
  const a=authorize(r,t);
  claimNonce(r.nonce);
  const result=execute(a.program);
  if(!inverseVerify(a.program,result.output))die('executor discrepancy');
  const body={schema:'httpc.aquarius.receipt.v1',issued_at:now(),request_sha256:a.request_sha256,nonce:r.nonce,epoch:r.epoch,
    audience:r.audience,receiver:r.receiver,wire_sha256:sha(unb64(r.wire)),torsion_sha256:r.torsion_sha256,
    output:result.output,original_gates:result.original_gates,executed_gates:result.executed_gates};
  return {body,signature:b64(sign(null,signed('httpc.receipt.v1',body),privateKey))};
}
export function verifyReceipt(r,t,receipt){
  // Validate historical receipt binding independently of current wall clock.
  const {approvals,...requestBody}=r;
  if(!keys(receipt,'body signature')||!keys(receipt.body,'schema issued_at request_sha256 nonce epoch audience receiver wire_sha256 torsion_sha256 output original_gates executed_gates'))die('invalid receipt structure');
  const b=receipt.body;
  if(!verify(null,signed('httpc.receipt.v1',b),t.receipt_public_key,unb64(receipt.signature)))die('invalid receipt signature');
  if(b.schema!=='httpc.aquarius.receipt.v1'||b.request_sha256!==hashObj(requestBody)||b.nonce!==r.nonce||b.epoch!==r.epoch||
    b.audience!==r.audience||b.receiver!==r.receiver||b.wire_sha256!==sha(unb64(r.wire))||b.torsion_sha256!==r.torsion_sha256)die('receipt binding mismatch');
  if(!Number.isSafeInteger(b.issued_at)||b.issued_at>now()+5)die('invalid receipt time');
  validateTrust(t);
  const historical=statement(r,t,b.issued_at);
  checkedApprovals(r,t,historical.body);
  const p=decode(unb64(r.wire));
  if(!eq(p,r.intent)||b.original_gates!==p.gates.length||b.executed_gates!==contract(p.gates).length||
    !inverseVerify(p,b.output))die('invalid computation certificate');
  return b;
}
export function sealProtocolCompact(message,options={}){
  if(!message||typeof message!=='object'||Array.isArray(message))die('compact protocol message must be an object');
  return sealCompactConjugate(message,options);
}
export function openProtocolCompact(wire,options={}){
  const res=openCompactConjugate(wire,options);
  if(!res.ok)die('compact frame '+res.status+': '+res.reason);
  if(!res.payload||typeof res.payload!=='object'||Array.isArray(res.payload))die('compact protocol payload must be an object');
  return res;
}
