#!/usr/bin/env node
// Offline, non-overwriting key ceremony. Never logs or uploads private material.
import { mkdir, writeFile, rm } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { createHash } from 'node:crypto';
const index=process.argv.indexOf('--out-dir');
if(index<0 || !process.argv[index+1]) throw new Error('usage: node scripts/generate-mldsa-keys.mjs --out-dir /private/new-directory');
const target=resolve(process.argv[index+1]);
// Refuse existing directories: generation must never silently rotate an active key.
await mkdir(target,{mode:0o700});
try {
 const pair=await crypto.subtle.generateKey('ML-DSA-87',true,['sign','verify']);
 const publicDer=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey));
 const privateDer=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
 const id=createHash('sha256').update(publicDer).digest('hex');
 const verification={AUTH_TOKEN_PROFILE:'ML-DSA-87',MLDSA_KEY_ID:id,MLDSA_PUBLIC_KEY:publicDer.toString('base64')};
 const probe=new TextEncoder().encode('Basyrix ML-DSA-87 provisioning pairwise consistency test v1');
 if(!await crypto.subtle.verify('ML-DSA-87',pair.publicKey,await crypto.subtle.sign('ML-DSA-87',pair.privateKey,probe),probe)) throw new Error('pairwise consistency test failed');
 await writeFile(join(target,'issuer-secrets.json'),JSON.stringify({...verification,MLDSA_PRIVATE_KEY:privateDer.toString('base64')})+'\n',{mode:0o600,flag:'wx'});
 await writeFile(join(target,'verifier-bindings.json'),JSON.stringify(verification)+'\n',{mode:0o600,flag:'wx'});
 privateDer.fill(0);
 console.log(`Generated ML-DSA-87 key pair. Public SPKI SHA-256 / key ID: ${id}. Private files are mode 0600; no key values printed.`);
} catch(error) { await rm(target,{recursive:true,force:true}); throw error; }
