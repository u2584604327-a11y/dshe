// The authenticated pipe carries route IDs. Custom requests also carry a URL for exact comparison with the native grant.
function createAccountModelWire(sendFrame) {
  const BEGIN=29, UPLOAD=30, COMMIT=31, CANCEL=32, PULL=33;
  const HEADERS=34, BODY=35, END=36, ERROR=37, UPLOAD_READY=38;
  const decode=new TextDecoder('utf-8',{fatal:true});
  const requests=new Map(), routes=new Set();
  let nextId=0, closed=false;

  function fault(code) { return Object.assign(new Error(code),{code}); }
  function finish(request,cause,notify=false) {
    if(requests.get(request.id)!==request)return;
    requests.delete(request.id);
    routes.delete(request.operation);
    request.signal?.removeEventListener('abort',request.abort);
    clearTimeout(request.timer);
    if(cause){
      request.admitted.reject(cause);
      request.response.reject(cause);
      request.controller?.error(cause);
    }else request.controller?.close();
    request.waiting?.resolve();
    if(notify&&!closed){try{sendFrame(CANCEL,request.id);}catch{/* The pipe owner handles disconnection. */}}
  }
  function apply(frame) {
    const {type,id,length,data}=frame;
    if(type<HEADERS||type>UPLOAD_READY)return false;
    if(id<=0||id>nextId)throw fault('E_DSH_MODEL_WIRE_ID');
    const request=requests.get(id);
    if(!request){if(type===BODY)data.fill(0);return true;}
    switch(type){
      case UPLOAD_READY:
        if(length||request.accepted)throw fault('E_DSH_MODEL_WIRE_UPLOAD');
        request.accepted=true;
        request.admitted.resolve();
        return true;
      case HEADERS: {
        if(!request.committed||request.controller||length<8)throw fault('E_DSH_MODEL_WIRE_HEADERS');
        const status=data.readUInt16BE(0);
        if(status<200||status>599||status===204||status===205||status===304)throw fault('E_DSH_MODEL_WIRE_STATUS');
        let offset=2;
        const headers=new Headers();
        for(const name of ['content-type','retry-after','request-id']){
          if(offset+2>length)throw fault('E_DSH_MODEL_WIRE_HEADERS');
          const size=data.readUInt16BE(offset);offset+=2;
          if(size>4096||offset+size>length)throw fault('E_DSH_MODEL_WIRE_HEADERS');
          if(size)headers.set(name,decode.decode(data.subarray(offset,offset+size)));
          offset+=size;
        }
        if(offset!==length)throw fault('E_DSH_MODEL_WIRE_HEADERS');
        clearTimeout(request.timer);
        const body=new ReadableStream({
          start(controller){request.controller=controller;},
          pull(){
            request.waiting=Promise.withResolvers();
            sendFrame(PULL,id);
            return request.waiting.promise;
          },
          cancel(){
            // The stream is already cancelled by the consumer.
            request.controller=undefined;
            finish(request,fault('MODEL_CANCELLED'),true);
          }
        },{highWaterMark:0});
        request.response.resolve(new Response(body,{status,headers}));
        return true;
      }
      case BODY: {
        if(!request.waiting||!request.controller||!length)throw fault('E_DSH_MODEL_WIRE_BODY');
        const waiting=request.waiting;
        request.waiting=undefined;
        const bytes=Uint8Array.from(data);data.fill(0);
        request.controller.enqueue(bytes);
        waiting.resolve();
        return true;
      }
      case END:
        if(length||!request.controller||!request.waiting)throw fault('E_DSH_MODEL_WIRE_END');
        finish(request);
        return true;
      case ERROR: {
        const code=decode.decode(data);
        if(!/^MODEL_[A-Z_]{1,48}$/u.test(code))throw fault('E_DSH_MODEL_WIRE_ERROR');
        finish(request,fault(code));
        return true;
      }
      default: throw fault('E_DSH_MODEL_WIRE_FRAME');
    }
  }
  async function request(operation,options,bytes,signal) {
    if(closed||nextId>=0x7fffffff)throw fault('MODEL_WIRE_UNAVAILABLE');
    if(routes.has(operation))throw fault('MODEL_ROUTE_BUSY');
    if(signal?.aborted)throw signal.reason;
    const active={id:++nextId,operation,signal,admitted:Promise.withResolvers(),response:Promise.withResolvers()};
    // Either phase may fail before its promise is first awaited.
    active.admitted.promise.catch(()=>{});
    active.response.promise.catch(()=>{});
    active.abort=()=>finish(active,signal.reason??fault('MODEL_CANCELLED'),true);
    requests.set(active.id,active);
    routes.add(operation);
    signal?.addEventListener('abort',active.abort,{once:true});
    active.timer=setTimeout(()=>finish(active,fault('MODEL_WIRE_TIMEOUT'),true),20000);
    try{
      const metadata=Buffer.alloc(6);metadata[0]=operation;metadata.writeUInt32BE(bytes.length,1);metadata[5]=options;
      sendFrame(BEGIN,active.id,metadata);
      await active.admitted.promise;
      if(!requests.has(active.id)) return await active.response.promise;
      for(let offset=0;offset<bytes.length;offset+=16384){
        if(!requests.has(active.id))return await active.response.promise;
        sendFrame(UPLOAD,active.id,bytes.subarray(offset,offset+16384));
        if((offset&65535)===49152)await new Promise(resolve=>setImmediate(resolve));
      }
      if(!requests.has(active.id))return await active.response.promise;
      sendFrame(COMMIT,active.id);
      active.committed=true;
      return await active.response.promise;
    }catch(cause){finish(active,cause,true);throw cause;}
  }
  return {apply,request,close(){
    closed=true;
    for(const request of requests.values())finish(request,fault('MODEL_PIPE_CLOSED'));
  }};
}

// Only audited DeepSeek adapter callsites receive this function. The reference
// denotes the already-authorized launch; Android supplies the actual token.
function createOriginalAccountFetch(modelWire) {
  const catalog='https://api.deepseek.com/models';
  const messages='https://api.deepseek.com/anthropic/v1/messages';
  const profile='https://platform.deepseek.com/auth-api/v0/users/current';
  return async (url,options)=>{
    const route=url===catalog&&options?.method==='GET'?0:url===messages&&options?.method==='POST'?1:
      url===profile&&options?.method==='GET'?2:-1;
    const headers=new Headers(options?.headers);
    const token=headers.get('x-dsh-auth-token');
    if(route<0||options?.redirect!=='error'||token!=='dsh-host-grant-reference'||
       (route!==1&&options.body!=null)||(route===1&&typeof options.body!=='string'))
      throw Object.assign(new Error('MODEL_ROUTE_OR_GRANT_REQUIRED'),{code:'MODEL_ROUTE_OR_GRANT_REQUIRED'});
    const beta=headers.get('anthropic-beta'), compact=headers.get('x-deepseek-harness-compact');
    if((beta!==null&&(route!==1||beta!=='mid-conversation-tool-changes-2026-07-01'))||
       (compact!==null&&(route!==1||compact!=='1')))
      throw Object.assign(new Error('MODEL_REQUEST_OPTIONS'),{code:'MODEL_REQUEST_OPTIONS'});
    const flags=(beta===null?0:1)|(compact===null?0:2);
    const length=route===1?Buffer.byteLength(options.body):0;
    if(length>8*1024*1024||(route===1&&length===0))throw new RangeError('MODEL_REQUEST_BOUND');
    const body=route===1?Buffer.from(options.body):Buffer.alloc(0);
    try{return await modelWire.request(route,flags,body,options.signal);}
    finally{body.fill(0);}
  };
}

function scopeOriginalPlatformGrant(provider,key,transport) {
  const {readRecord,modifyRecord,deleteRecord}=provider;
  let current=transport.hostAccount;
  provider.readRecord=function(record){
    if(record!==key)return Reflect.apply(readRecord,this,arguments);
    return Promise.resolve(current?{kind:'grant',payload:{
      version:1,issuer:'https://platform.deepseek.com',token:'dsh-host-grant-reference'
    }}:undefined);
  };
  provider.modifyRecord=function(record){
    if(record!==key)return Reflect.apply(modifyRecord,this,arguments);
    return Promise.reject(Object.assign(new Error('MODEL_ACCOUNT_USE_ANDROID_SETTINGS'),
      {code:'MODEL_ACCOUNT_USE_ANDROID_SETTINGS'}));
  };
  provider.deleteRecord=async function(record){
    if(record!==key)return Reflect.apply(deleteRecord,this,arguments);
    if(!current)return;
    current=false;
    await transport.accountSignOut();
  };
}

// The reference is deliberately public. Only a separate native grant for this
// generation and exact endpoint permits an upstream request and selects a key.
function customModelFetch(wire,input,options) {
  const request=input instanceof Request?input:null;
  const headers=new Headers(options?.headers??request?.headers);
  if(headers.get('authorization')!=='Bearer dsh-next-provider' && headers.get('x-api-key')!=='dsh-next-provider')
    return null;
  return (async()=>{
    const url=new URL(request?.url??input);
    const method=(options?.method??request?.method??'GET').toUpperCase();
    if(url.protocol!=='https:' || url.username || url.password || url.hash ||
       !['GET','POST'].includes(method)) throw new Error('MODEL_PROVIDER_SCOPE');
    // v138 clients send stringified JSON. Do not buffer an arbitrary Request stream.
    const body=options?.body;
    if((method==='POST' && typeof body!=='string') || (method==='GET' && (body!=null||request?.body)))
      throw new Error('MODEL_REQUEST_BOUND');
    const prefix=url.href+'\0';
    if(prefix.length>1200 || Buffer.byteLength(prefix)+Buffer.byteLength(body??'')>8388608)
      throw new Error('MODEL_REQUEST_BOUND');
    let flags=0;
    const features=headers.get('anthropic-beta');
    if(features){
      const supported=['fine-grained-tool-streaming-2025-05-14','interleaved-thinking-2025-05-14',
        'server-side-fallback-2026-07-01','mid-conversation-output-config-2026-07-01',
        'thinking-binding-controls-2026-08-01','inline-tools-2026-09-15'];
      for(const feature of features.split(',')){
        const index=supported.indexOf(feature.trim());
        if(index<0)throw new Error('MODEL_REQUEST_OPTIONS');
        flags|=1<<index;
      }
    }
    const framed=Buffer.from(prefix+(body??''));
    try{return await wire.request(method==='GET'?3:4,flags,framed,options?.signal??request?.signal);}
    finally{framed.fill(0);}
  })();
}
