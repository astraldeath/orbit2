import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gateway, Denied } from '../example/gateway.mjs';
import { verify } from 'orbit2-pow/server';
import vectors from './vectors.json' with {type:'json'};

const key=Buffer.alloc(16,1);
const proof=Buffer.from(vectors[0].proof,'hex');
const submission=Buffer.concat([key,proof]);
const origin='https://shop.example';

async function setup(t,options={}){
  const dir=mkdtempSync(join(tmpdir(),'orbit2-'));
  const file=join(dir,'test.sqlite');
  const db=new DatabaseSync(file);
  db.exec('CREATE TABLE actions(id BLOB)');
  const state={
    now:1000,
    scope:{principal:Buffer.from('user'), session:Buffer.from('session'), action:Buffer.from('order')},
  };
  const handler=gateway({
    db,origin,verify,
    clock:()=>state.now,
    authorize:()=>state.scope,
    apply:(db,scope,id)=>{db.prepare('INSERT INTO actions VALUES (?)').run(id);},
    ...options,
  });
  const server=createServer(handler);
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  const url='http://127.0.0.1:'+server.address().port+'/pow/';
  t.after(async()=>{
    await new Promise(resolve=>server.close(resolve));
    db.close();
    rmSync(dir,{recursive:true,force:true});
  });
  async function request(route,body=key,headers={}){
    const res=await fetch(url+route,{method:'POST',headers:{origin,'Content-Type':'application/octet-stream',...headers},body});
    assert.equal(res.headers.get('cache-control'),'no-store');
    return {status:res.status,body:Buffer.from(await res.arrayBuffer())};
  }
  async function code(...args){return (await request(...args)).status;}
  async function issue(){
    const nonce=await request('challenge');
    assert.equal(nonce.status,200);
    assert.equal(nonce.body.length,32);
    assert.deepEqual((await request('challenge')).body,nonce.body);
    // Use a known challenge to test the real verifier without running the solver
    const updated=db.prepare('UPDATE pending SET challenge=? WHERE challenge=?').run(proof.subarray(6,38),nonce.body);
    assert.equal(updated.changes,1);
  }
  function count(){return db.prepare('SELECT count(*) AS n FROM actions').get().n;}
  return {db,file,handler,state,code,issue,count,request};
}

test('check origin, body size, content type and session',async t=>{
  const {code,state}=await setup(t);
  assert.equal(await code('unknown'),404);
  assert.equal(await code('challenge',key,{origin:'https://other.example'}),403);
  assert.equal(await code('challenge',key,{'Content-Type':'text/plain'}),415);
  assert.equal(await code('challenge',Buffer.alloc(15)),400);
  assert.equal(await code('complete',key),400);
  state.scope=null;
  assert.equal(await code('challenge'),403);
});

test('only one concurrent submission commits and a lost reply can be recovered',async t=>{
  const {code,issue,count,file,handler}=await setup(t);
  assert.equal(await code('status'),404);
  await issue();
  assert.equal(await code('status'),202);
  const changed=Buffer.from(submission);
  changed[87]^=1;
  assert.equal(await code('complete',changed),403);
  const responses=await Promise.all(Array.from({length:4},()=>code('complete',submission)));
  assert.deepEqual(responses.sort(),[204,409,409,409]);
  assert.equal(await code('challenge'),204);
  handler.pause();
  assert.equal(await code('status'),204);
  assert.equal(count(),1);
  const other=new DatabaseSync(file);
  try{
    assert.equal(other.prepare('SELECT done FROM o160_operations').get().done,1);
    assert.equal(other.prepare('SELECT count(*) AS n FROM pending').get().n,0);
  }finally{other.close();}
});

test('a challenge belongs to the original session and action',async t=>{
  const {code,issue,state}=await setup(t);
  await issue();
  const original=state.scope;
  state.scope={...original,action:Buffer.from('refund')};
  assert.equal(await code('challenge'),409);
  state.scope={...original,session:Buffer.from('new session')};
  assert.equal(await code('complete',submission),403);
  state.scope=original;
  assert.equal(await code('complete',submission),204);
});

test('a failed action rolls back the change, receipt and proof consumption',async t=>{
  let deny=true;
  const {code,issue,count,handler}=await setup(t,{apply(db,scope,id){
    db.prepare('INSERT INTO actions VALUES(?)').run(id);
    if(deny)throw new Denied();
  }});
  await issue();
  assert.equal(await code('complete',submission),403);
  assert.equal(count(),0);
  assert.equal(await code('status'),202);
  handler.pause();
  assert.equal(await code('complete',submission),503);
  handler.pause(false);
  deny=false;
  assert.equal(await code('complete',submission),204);
  assert.equal(count(),1);
});

test('recheck expiry and pause after verification',async t=>{
  let pause=true;
  const {state,handler,code,issue,count}=await setup(t,{verify(){
    if(pause)handler.pause();
    else state.now+=120;
    return true;
  }});
  await issue();
  assert.equal(await code('complete',submission),503);
  pause=false;
  handler.pause(false);
  assert.equal(await code('complete',submission),403);
  assert.equal(count(),0);
  state.now+=600;
  assert.equal(await code('status'),404);
});

test('database contention returns a temporary error without losing the proof',async t=>{
  const {code,issue,file,count}=await setup(t);
  await issue();
  const other=new DatabaseSync(file);
  try{
    other.exec('BEGIN IMMEDIATE');
    assert.equal(await code('complete',submission),503);
    assert.equal(count(),0);
  }finally{other.close();}
  assert.equal(await code('complete',submission),204);
});

test('enforce rate windows and storage limits',async t=>{
  const {state,code}=await setup(t,{requests:3,issues:1,principals:1,capacity:1});
  assert.equal(await code('challenge'),200);
  assert.equal(await code('challenge'),429);
  assert.equal(await code('status'),202);
  assert.equal(await code('status'),202);
  assert.equal(await code('status'),429);
  state.scope.principal=Buffer.from('other');
  assert.equal(await code('challenge'),503);
  state.now+=60;
  assert.equal(await code('challenge',Buffer.alloc(16)),503);
  state.now+=120;
  assert.equal(await code('challenge',Buffer.alloc(16)),200);
});

test('limit concurrent requests',async t=>{
  const entered=Promise.withResolvers();
  const resume=Promise.withResolvers();
  const {code,state}=await setup(t,{concurrency:1,async authorize(){
    entered.resolve();
    await resume.promise;
    return state.scope;
  }});
  const first=code('challenge');
  await entered.promise;
  try{assert.equal(await code('challenge'),503);}
  finally{resume.resolve();}
  assert.equal(await first,200);
});
