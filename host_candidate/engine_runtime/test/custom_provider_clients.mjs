// Exercise fetch shapes from the SDK bytes distributed in v138. This host
// check uses a local wire recorder; no model or external account is contacted.
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
const sdk=name=>import(pathToFileURL(process.argv[2]+'/node_modules/'+name+'/index.mjs'));
const {default:OpenAI}=await sdk('openai');
const {default:Anthropic}=await sdk('@anthropic-ai/sdk');
const calls=[];
const wire={async request(op,flags,bytes){
  const split=bytes.indexOf(0);
  assert.ok(split>0);
  const url=bytes.subarray(0,split).toString();
  if(op===4)assert.equal(JSON.parse(bytes.subarray(split+1)).model,'configured');
  else assert.equal(bytes.length,split+1);
  calls.push([op,flags,url]);
  return new Response('{"data":[]}',{headers:{'content-type':'application/json'}});
}};
const fetch=(url,options)=>{
  const result=customModelFetch(wire,url,options);
  assert.ok(result,'configured SDK credential must be intercepted');
  return result;
};
const openai=new OpenAI({apiKey:'dsh-next-provider',baseURL:'https://example.test/prefix/v1',fetch,maxRetries:0});
await openai.models.list();
await openai.chat.completions.create({model:'configured',messages:[],stream:true}).asResponse();
await openai.responses.create({model:'configured',input:'test',stream:true}).asResponse();
const anthropic=new Anthropic({apiKey:'dsh-next-provider',baseURL:'https://example.test/prefix',fetch,maxRetries:0});
await anthropic.beta.messages.create({model:'configured',max_tokens:3,messages:[],stream:true,
  betas:['inline-tools-2026-09-15']}).asResponse();
assert.deepEqual(calls,[[3,0,'https://example.test/prefix/v1/models'],[4,0,'https://example.test/prefix/v1/chat/completions'],
  [4,0,'https://example.test/prefix/v1/responses'],[4,32,'https://example.test/prefix/v1/messages?beta=true']]);
console.log('NEXT_ORIGINAL_PROVIDER_SDK_DIRECTORY_AND_THREE_GENERATION_REQUESTS=PASS_HOST');
