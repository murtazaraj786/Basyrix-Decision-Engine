//! Thin workerd I/O and Web Crypto adapter. Provider protocol, ownership and deployment
//! decisions stay in the host-tested Rust modules.
use super::*;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use worker::Env;

#[wasm_bindgen(inline_js = r#"
const enc = new TextEncoder();
const b64 = b => btoa(String.fromCharCode(...b));
const unb64 = s => Uint8Array.from(atob(s), c=>c.charCodeAt(0));
const hex = b => Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const rawhex = s => Uint8Array.from(s.match(/../g)??[],n=>parseInt(n,16));
const url64 = b => b64(b).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const digest = async s => hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const hmac = async (key,text,hash='SHA-256') => {
  const k=await crypto.subtle.importKey('raw',key,{name:'HMAC',hash},false,['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC',k,enc.encode(text)));
};
export async function hubRequest(raw) {
  const q=JSON.parse(raw);const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),15000);
  try {
    const r=await fetch(q.url,{method:q.method,headers:q.headers,body:q.method==='GET'?undefined:q.body,redirect:'manual',signal:controller.signal});
    const reader=r.body?.getReader();const chunks=[];let size=0;
    if(reader) while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>2097152){await reader.cancel();throw Error('provider response exceeds 2 MiB');}chunks.push(value);}
    const bytes=new Uint8Array(size);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.length;}
    return JSON.stringify({status:r.status,headers:Array.from(r.headers.entries()).filter(([k])=>['link','nextpageuri','mc-siem-token','retry-after','azure-asyncoperation','location'].includes(k)),body:new TextDecoder('utf-8',{fatal:true}).decode(bytes)});
  } finally {clearTimeout(timer);}
}
export async function hubProtect(kind,key,previous,aad,raw) {
  const importKey=k=>crypto.subtle.importKey('raw',rawhex(k),'AES-GCM',false,['encrypt','decrypt']);
  if(!/^[0-9a-f]{64}$/i.test(key))throw Error('HUB_SEAL_KEY is not configured');
  if(kind==='seal'){
    const iv=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(aad)},await importKey(key),enc.encode(raw));
    return JSON.stringify({v:1,iv:b64(iv),cipher:b64(new Uint8Array(cipher))});
  }
  const sealed=JSON.parse(raw);if(sealed.v!==1)throw Error('unsupported secret envelope');
  for(const candidate of [key,previous].filter(k=>/^[0-9a-f]{64}$/i.test(k))){try{return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(sealed.iv),additionalData:enc.encode(aad)},await importKey(candidate),unb64(sealed.cipher)));}catch{}}
  throw Error('connection secret could not be authenticated');
}
export async function hubOperation(kind,raw) {
  const v=JSON.parse(raw);
  if(kind==='date')return JSON.stringify(new Date(v.ms).toISOString());
  if(kind==='random')return JSON.stringify(hex(crypto.getRandomValues(new Uint8Array(32))));
  if(kind==='aws'){
    const date=new Date(v.now_ms).toISOString().replace(/[-:]|\.\d{3}/g,'');const day=date.slice(0,8);const host=new URL(v.url).host;
    const headers={'content-type':'application/x-amz-json-1.1',host,'x-amz-date':date,'x-amz-target':'com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents'};
    if(v.secret.session_token)headers['x-amz-security-token']=v.secret.session_token;
    const keys=Object.keys(headers).sort();const signed=keys.join(';');const canonical=keys.map(k=>k+':'+headers[k].trim()+'\n').join('');
    const request=['POST','/','',canonical,signed,await digest(v.body)].join('\n');const scope=day+'/'+v.region+'/cloudtrail/aws4_request';
    const toSign=['AWS4-HMAC-SHA256',date,scope,await digest(request)].join('\n');
    const key=await hmac(await hmac(await hmac(await hmac(enc.encode('AWS4'+v.secret.secret_access_key),day),v.region),'cloudtrail'),'aws4_request');
    headers.authorization='AWS4-HMAC-SHA256 Credential='+v.access_key_id+'/'+scope+', SignedHeaders='+signed+', Signature='+hex(await hmac(key,toSign));delete headers.host;
    return JSON.stringify(Object.entries(headers));
  }
  if(kind==='gcp'){
    const header=url64(enc.encode(JSON.stringify({alg:'RS256',typ:'JWT'})));const now=Math.floor(v.now_ms/1000);
    const payload=url64(enc.encode(JSON.stringify({iss:v.email,scope:'https://www.googleapis.com/auth/logging.read',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+300})));
    const key=await crypto.subtle.importKey('pkcs8',unb64(v.key.replace(/-----[^-]+-----|\s/g,'')),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
    const input=header+'.'+payload;const signature=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,enc.encode(input));return JSON.stringify(input+'.'+url64(new Uint8Array(signature)));
  }
  if(kind==='mimecast'){
    const date=new Date(v.now_ms).toUTCString().replace('GMT','UTC');const s=v.secrets;
    const signature=b64(await hmac(unb64(s.secret_key),date+':'+v.request_id+':'+v.path+':'+s.application_key,'SHA-1'));
    return JSON.stringify([['x-mc-date',date],['x-mc-req-id',v.request_id],['x-mc-app-id',v.application_id],['authorization','MC '+s.access_key+':'+signature]]);
  }
  throw Error('unsupported runtime operation');
}
"#)]
extern "C" {
    #[wasm_bindgen(js_name=hubRequest)]
    fn request_js(raw: &str) -> js_sys::Promise;
    #[wasm_bindgen(js_name=hubProtect)]
    fn protect_js(kind: &str, key: &str, previous: &str, aad: &str, raw: &str) -> js_sys::Promise;
    #[wasm_bindgen(js_name=hubOperation)]
    fn operation_js(kind: &str, raw: &str) -> js_sys::Promise;
}
pub struct WorkerServices(pub Env);
async fn text(p: js_sys::Promise) -> Result<String, Fault> {
    JsFuture::from(p)
        .await
        .map_err(|_| Fault::new("hub provider or protected-storage operation failed"))?
        .as_string()
        .ok_or(Fault::new("hub runtime returned invalid text"))
}
impl Services for WorkerServices {
    async fn request(&self, q: HttpRequest) -> Result<HttpResponse, Fault> {
        let raw = text(request_js(&json!({"method":q.method,"url":q.url,"headers":q.headers,"body":q.body}).to_string())).await?;
        let v: Value = serde_json::from_str(&raw).map_err(|_| Fault::new("hub network response invalid"))?;
        Ok(HttpResponse {
            status: v["status"].as_u64().unwrap_or(500) as u16,
            headers: serde_json::from_value(v["headers"].clone()).unwrap_or_default(),
            body: v["body"].as_str().unwrap_or("").into(),
        })
    }
    async fn seal(&self, aad: &str, plain: &str) -> Result<String, Fault> {
        let key = self.0.secret("HUB_SEAL_KEY").map_err(|_| Fault::new("Hub credential storage is not configured"))?.to_string();
        text(protect_js("seal", &key, "", aad, plain)).await
    }
    async fn open(&self, aad: &str, sealed: &str) -> Result<String, Fault> {
        let key = self.0.secret("HUB_SEAL_KEY").map_err(|_| Fault::new("Hub credential storage is not configured"))?.to_string();
        let previous = self.0.secret("HUB_SEAL_KEY_PREVIOUS").map(|s| s.to_string()).unwrap_or_default();
        text(protect_js("open", &key, &previous, aad, sealed)).await
    }
    async fn operation(&self, kind: &str, input: Value) -> Result<Value, Fault> {
        serde_json::from_str(&text(operation_js(kind, &input.to_string())).await?).map_err(|_| Fault::new("hub runtime operation failed"))
    }
}
