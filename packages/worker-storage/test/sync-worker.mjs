// Exercises the same compiled mTLS Worker against D1 and a disposable libSQL primary.
// Miniflare supplies edge certificate metadata. Endpoint private keys stay in Rust.
import assert from 'node:assert/strict';
import {readFile, mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {resolve} from 'node:path';
import {Miniflare, convertV4MiniflareOptions} from 'miniflare';
const input = [];
for await (const chunk of process.stdin) input.push(chunk);
const fixture = JSON.parse(Buffer.concat(input));
const root = resolve(import.meta.dirname, '../../../foctet-sync/examples/worker/build');
const state = await mkdtemp(resolve(tmpdir(), 'foctet-sync-workerd-'));
const fingerprints = ['ab','bc','cd'].map(s => s.repeat(32));
const acl = Object.fromEntries(fingerprints.map((key,i) => [key,fixture.ids[i]]));
let mf;
try {
  for (const backend of ['d1','libsql']) {
    const options = {
      modulesRoot:root, modules: [
        {type:'ESModule', path:resolve(root,'index.js'),contents:await readFile(resolve(root,'index.js'),'utf8')},
        {type:'CompiledWasm', path:resolve(root,'index_bg.wasm'),contents:await readFile(resolve(root,'index_bg.wasm'))}
      ], compatibilityDate:'2026-10-19', compatibilityFlags:['nodejs_compat'],d1Databases:['DB'],
      bindings:{NAMESPACE:fixture.namespace,AUTHORITY:fixture.authority,RETENTION:'allow-unbounded',
        SIGNED_ROSTER:fixture.roster,CERTIFICATE_ACL:JSON.stringify(acl),BACKEND:backend,
        LIBSQL_URL:process.env.FOCTET_TEST_TURSO_URL,LIBSQL_TOKEN:''}
    };
    const start=()=>new Miniflare({...convertV4MiniflareOptions(options),resourcePersistencePath:state,isolatedResourcePersistencePath:state});
    mf=start();
    const call=async (device,payload,verified='SUCCESS') => mf.dispatchFetch('https://fixture.test/v1/sync',{
      method:'POST',body:Buffer.from(payload,'hex'),cf:{tlsClientAuth:{certVerified:verified,certRevoked:'0',certFingerprintSHA256:fingerprints[device]}}
    });
    const request=async (id,payload) => {
      const r=await call(id,payload);assert.equal(r.status,200);return Buffer.from(await r.arrayBuffer()).toString('hex');
    };
    assert.equal((await call(0,fixture.publish,'NONE')).status,403);
    assert.equal(await request(0,fixture.publish),fixture.accepted);
    assert.equal(await request(1,fixture.fetch),fixture.page);
    const results=await Promise.all([request(1,fixture.ack1),request(2,fixture.ack2)]);
    assert.ok(results.every(v=>v===fixture.done || v===fixture.conflict));
    await mf.dispose();mf=start();
    assert.equal(await request(1,fixture.ack1),fixture.done);
    assert.equal(await request(2,fixture.ack2),fixture.done);
    assert.equal(await request(2,fixture.fetch),fixture.empty);
    assert.equal(await request(0,fixture.publish),fixture.accepted);
    assert.equal(await request(2,fixture.fetch),fixture.empty);
    await mf.dispose();mf=undefined;
    console.log('PASS',backend,'signed fan-out, concurrent acknowledgements, restart and delete-on-delivery');
  }
} finally {
  if(mf) await mf.dispose();
  await rm(state,{recursive:true,force:true});
}
