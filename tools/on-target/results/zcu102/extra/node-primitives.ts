import { generateSigningKey, randBytes, signEcdsa, verifyEcdsa, ecdhKeygenRaw, ecdhComputeRaw, assertValidP384Point } from "./src/crypto/primitives.ts";
import { createECDH } from "node:crypto";
const s=generateSigningKey(),m=randBytes(310),g=signEcdsa(s.privateKey,m),a=ecdhKeygenRaw(),b=ecdhKeygenRaw(),pub=b.getPublicKey(),d=a.getPrivateKey();
const T:any={sign:()=>signEcdsa(s.privateKey,m),verify:()=>verifyEcdsa(s.publicKey,m,g),keygen:()=>ecdhKeygenRaw(),derive:()=>ecdhComputeRaw(a,pub),validate:()=>assertValidP384Point(pub),setPrivateKey:()=>{const e=createECDH("secp384r1");e.setPrivateKey(d)}};
for(const k in T){for(let i=0;i<10;i++)T[k]();const x:number[]=[];for(let i=0;i<200;i++){const t=process.hrtime.bigint();T[k]();x.push(Number(process.hrtime.bigint()-t)/1e6)}x.sort((p,q)=>p-q);console.log(k,"median ms",x[100].toFixed(2))}
