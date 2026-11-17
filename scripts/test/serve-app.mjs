// Dependency-free loopback server for app browser tests. Never used by production Workers.
import {createServer} from 'node:http';
import {readFile,stat} from 'node:fs/promises';
import {resolve,extname,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../../app/',import.meta.url)).replace(/\/$/,'');
const mime={'.html':'text/html','.js':'text/javascript','.mjs':'text/javascript','.css':'text/css','.json':'application/json','.png':'image/png','.svg':'image/svg+xml','.jpg':'image/jpeg','.webm':'video/webm','.mp4':'video/mp4','.wasm':'application/wasm'};
createServer(async(req,res)=>{
 try{
  const pathname=decodeURIComponent(new URL(req.url,'http://127.0.0.1').pathname);
  if(!['GET','HEAD'].includes(req.method)){res.writeHead(405).end();return;}
  const target=resolve(root,'.'+pathname);
  if((target!==root&&!target.startsWith(root+sep))||pathname.split('/').some(p=>p.startsWith('.'))){res.writeHead(404).end();return;}
  const file=(await stat(target)).isDirectory()?resolve(target,'index.html'):target;
  const body=await readFile(file);res.writeHead(200,{'content-type':mime[extname(file)]||'application/octet-stream','cache-control':'no-store'});res.end(req.method==='HEAD'?undefined:body);
 }catch{res.writeHead(404).end();}
}).listen(4173,'127.0.0.1');
