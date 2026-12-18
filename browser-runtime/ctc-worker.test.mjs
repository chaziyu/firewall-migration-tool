import test from 'node:test';
import assert from 'node:assert/strict';
import {parseProvisioning,infer} from './ctc-worker.mjs';
const profile = {schema_version:1,provider:'ctc',enabled:1,base_url:'http://10.1.2.3:18789/v1',model:'synthetic-model',api_key:'synthetic-test-token',timeout:10,allow_http:1};
test('only approved literal private addresses and explicit HTTP opt-in are accepted',()=>{
  assert.equal(parseProvisioning(profile).endpoint,'http://10.1.2.3:18789/v1/chat/completions');
  for (const base_url of ['http://127.0.0.1/v1','http://8.8.8.8/v1','http://example.invalid/v1','http://10.1.2.3@8.8.8.8/v1','http://010.1.2.3/v1','http://10.1.2.3/v1?x=1','http://10.1.2.3/v1/chat/completions','http://10.1.2.3/v1%2F','http://10.1.2.3:0/v1']) assert.throws(()=>parseProvisioning({...profile,base_url}));
  assert.throws(()=>parseProvisioning({...profile,allow_http:0}));
  assert.throws(()=>parseProvisioning({...profile,api_key:'token\r\n'}));
  assert.throws(()=>parseProvisioning({...profile,extra:true}));
});
test('CTC inference uses bearer auth, no redirects or credentials and redacts token echoes',async()=>{
  const p=parseProvisioning(profile);
  const answer=await infer(p,[{role:'user',content:'Hello '+p.key}],16,async(url,init)=>{
    assert.equal(url,p.endpoint); assert.equal(init.headers.Authorization,'Bearer '+p.key);
    assert.equal(init.redirect,'error'); assert.equal(init.credentials,'omit'); assert.equal(init.mode,'cors');
    assert.equal(init.targetAddressSpace,'local'); assert.ok(!init.body.includes(p.key));
    return new Response(JSON.stringify({choices:[{message:{content:'OK '+p.key}}]}));
  });
  assert.equal(answer,'OK [REDACTED]');
});
test('HTTP error and network failures do not leak provider response or token',async()=>{
  const p=parseProvisioning(profile);
  await assert.rejects(infer(p,[{role:'user',content:'test'}],16,async()=>new Response(p.key,{status:401})),/Authentication failed/);
  await assert.rejects(infer(p,[{role:'user',content:'test'}],16,async()=>{throw Error(p.key)}),/CORS/);
});
