#!/usr/bin/env node
import {readFileSync,writeFileSync} from 'node:fs';
import {canonical} from '../src/seam.mjs';
import {makeRequest,approve,verifyReceipt,validateTrust,sealProtocolCompact,openProtocolCompact} from '../src/product/protocol.mjs';
import {createGateway,createRelay,submit,packTunnelN2,applyTunnelN2} from '../src/product/transport.mjs';
const read=p=>JSON.parse(readFileSync(p,'utf8'));
const write=(p,v)=>writeFileSync(p,canonical(v)+'\n',{mode:0o600,flag:'wx'});
const writeBin=(p,b)=>writeFileSync(p,b,{mode:0o600,flag:'wx'});
const [cmd,...args]=process.argv.slice(2);
try{
  switch(cmd){
    case 'gateway':case 'relay':{
      const c=read(args[0]);const s=cmd==='gateway'?createGateway(c):createRelay(c);
      s.listen(c.port,c.bind,()=>console.log(cmd+' listening '+c.bind+':'+s.address().port));break;
    }
    case 'prepare':{
      const [trust,program,out]=args;write(out,makeRequest(read(program),read(trust)));break;
    }
    case 'approve':{
      const [trust,request,authority,key,out]=args;write(out,approve(read(request),read(trust),authority,readFileSync(key)));break;
    }
    case 'assemble':{
      const [request,out,...approvals]=args;const r=read(request);r.approvals=approvals.map(read);write(out,r);break;
    }
    case 'submit':{
      const compact=args.includes('--compact');
      const pos=args.filter(a=>a!=='--compact');
      const [config,request,out]=pos;
      const r=await submit(read(config),read(request),{compact});
      if(r.status!==200)throw new Error('gateway rejected: '+r.status);
      write(out,r.payload);break;
    }
    case 'verify':{
      const [trust,request,receipt]=args;console.log(canonical(verifyReceipt(read(request),validateTrust(read(trust)),read(receipt))));break;
    }
    case 'seal-compact':{
      const [input,out,shardArg,epochArg]=args;
      const opts={};
      if(shardArg!==undefined)opts.shardId=Number(shardArg)>>>0;
      if(epochArg!==undefined)opts.signedEpoch=Number(epochArg)|0;
      const wire=sealProtocolCompact(read(input),opts);
      writeBin(out,wire);
      console.log(canonical({ok:true,bytes:wire.length,shardId:opts.shardId??0,signedEpoch:opts.signedEpoch??0}));
      break;
    }
    case 'open-compact':{
      const [input,shardArg,epochArg]=args;
      const opts={};
      if(shardArg!==undefined)opts.expectedShardId=Number(shardArg)>>>0;
      if(epochArg!==undefined)opts.expectedSignedEpoch=Number(epochArg)|0;
      const opened=openProtocolCompact(readFileSync(input),opts);
      console.log(canonical({ok:true,status:opened.status,shardId:opened.daat.refId,signedEpoch:opened.hwm1.signedEpoch,payload:opened.payload}));
      break;
    }
    case 'pack-tunnel':{
      const [basePath,curPath,out,shardArg,epochArg]=args;
      const packed=packTunnelN2(readFileSync(basePath),readFileSync(curPath),{
        shardId:shardArg!==undefined?(Number(shardArg)>>>0):0,
        baseEpoch:epochArg!==undefined?BigInt(epochArg):0n
      });
      writeBin(out,packed.packet);
      console.log(canonical({ok:true,deltaCount:packed.deltaCount,totalParticles:packed.totalParticles,wireBytes:packed.wireBytes,rawSlabBytes:packed.rawSlabBytes}));
      break;
    }
    case 'apply-tunnel':{
      const [packetPath,slabPath,out]=args;
      const slab=Buffer.from(readFileSync(slabPath));
      const res=applyTunnelN2(readFileSync(packetPath),slab);
      if(!res.ok)throw new Error('tunnel '+res.status+': '+res.reason);
      writeBin(out,slab);
      console.log(canonical({ok:true,status:res.status,deltaCount:res.deltaCount,shardId:res.shardId,baseEpoch:String(res.baseEpoch)}));
      break;
    }
    default:throw new Error('Commands: gateway config | relay config | prepare trust program out | approve trust request authority key out | assemble request out approvals... | submit client request out [--compact] | verify trust request receipt | seal-compact in.json out.bin [shardId] [epoch] | open-compact in.bin [shardId] [epoch] | pack-tunnel base.bin cur.bin out.bin [shardId] [epoch] | apply-tunnel packet.bin slab.bin out.bin');
  }
}catch(e){console.error(e.message);process.exitCode=1;}
