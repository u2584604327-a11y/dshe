// Node side of the diagnostic wire test. Real app framing wraps these same
// type/id/payload values in the authenticated profile transport.
import assert from 'node:assert/strict';
import {once} from 'node:events';

const wire=createAccountModelWire((type,id,payload=Buffer.alloc(0))=>{
  const header=Buffer.alloc(9);
  header[0]=type;header.writeUInt32BE(id,1);header.writeUInt32BE(payload.length,5);
  process.stdout.write(Buffer.concat([header,payload]));
});
let incoming=Buffer.alloc(0);
process.stdin.on('data',part=>{
  incoming=Buffer.concat([incoming,part]);
  while(incoming.length>=9){
    const length=incoming.readUInt32BE(5);
    if(incoming.length<9+length)break;
    const type=incoming[0],id=incoming.readUInt32BE(1),data=incoming.subarray(9,9+length);
    incoming=incoming.subarray(9+length);
    assert.equal(wire.apply({type,id,length,data}),true);
  }
});
const accountFetch=createOriginalAccountFetch(wire);
const key='deepseek-account-platform/default';
const provider={
  async readRecord(){return {kind:'grant',payload:{token:'worker-supplied-token'}};},
  async modifyRecord(){throw Error('unexpected write');},
  async deleteRecord(){throw Error('unexpected delete');}
};
const noAuthority={...provider};
scopeOriginalPlatformGrant(noAuthority,key,{hostAccount:false,accountSignOut(){throw Error('guest logout');}});
assert.equal(await noAuthority.readRecord(key),undefined);
await assert.rejects(noAuthority.modifyRecord(key),{code:'MODEL_ACCOUNT_USE_ANDROID_SETTINGS'});
let signOuts=0;
scopeOriginalPlatformGrant(provider,key,{hostAccount:true,accountSignOut(){signOuts++;}});
assert.equal((await provider.readRecord(key)).payload.token,'dsh-host-grant-reference');
assert.equal((await provider.readRecord('other/key')).payload.token,'worker-supplied-token');
const endpoint='https://api.deepseek.com/anthropic/v1/messages';
const options={method:'POST',redirect:'error',headers:{'x-dsh-auth-token':'dsh-host-grant-reference'},body:'{}'};
await assert.rejects(accountFetch('https://api.deepseek.com/anthropic/v1/files',options),{code:'MODEL_ROUTE_OR_GRANT_REQUIRED'});
await assert.rejects(accountFetch(endpoint,{...options,headers:{'x-dsh-auth-token':'worker-supplied-token'}}),{code:'MODEL_ROUTE_OR_GRANT_REQUIRED'});
await assert.rejects(accountFetch(endpoint,{...options,headers:{...options.headers,'anthropic-beta':'files-api-2025-04-14'}}),
  {code:'MODEL_REQUEST_OPTIONS'});
await assert.rejects(accountFetch(endpoint,options),{code:'MODEL_LAUNCH_SCOPE_REQUIRED'});
const response=await accountFetch(endpoint,{...options,headers:{...options.headers,
  'anthropic-beta':'mid-conversation-tool-changes-2026-07-01','x-deepseek-harness-compact':'1'}});
assert.equal(response.status,200);
assert.equal(response.headers.get('content-type'),'text/event-stream');
const reader=response.body.getReader();
assert.equal(new TextDecoder().decode((await reader.read()).value),'data: one\n\n');
await assert.rejects(accountFetch(endpoint,options),{code:'MODEL_ROUTE_BUSY'});
const profile=await accountFetch('https://platform.deepseek.com/auth-api/v0/users/current',{
  method:'GET',redirect:'error',headers:options.headers
});
assert.deepEqual(await profile.json(),{account:'disposable-profile'});
assert.equal(new TextDecoder().decode((await reader.read()).value),'data: two\n\n');
assert.equal((await reader.read()).done,true);
const controller=new AbortController();
const stopped=await accountFetch(endpoint,{...options,signal:controller.signal});
const pending=stopped.body.getReader();
assert.equal(new TextDecoder().decode((await pending.read()).value),'data: first\n\n');
await provider.deleteRecord(key);
await provider.deleteRecord(key);
assert.equal(signOuts,1);
assert.equal(await provider.readRecord(key),undefined);
controller.abort();
await assert.rejects(pending.read(),{name:'AbortError'});
wire.close();
process.stdin.destroy();
if(process.stdout.writableLength)await once(process.stdout,'drain');
