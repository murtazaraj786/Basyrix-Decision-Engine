import puppeteer from './.upstream/node_modules/puppeteer/lib/puppeteer/puppeteer.js';
import { mkdir, writeFile } from 'node:fs/promises';
const out = new URL('./qa-artifacts/', import.meta.url).pathname;
await mkdir(out,{recursive:true});
const browser=await puppeteer.launch({executablePath:process.env.GODSEYE_CHROMIUM || '/usr/bin/chromium',headless:true,args:['--no-sandbox','--use-gl=angle','--use-angle=swiftshader','--enable-unsafe-swiftshader']});
try {
 for (const width of (process.env.GODSEYE_QA_WIDTHS || "1440,390").split(",").map(Number)) {
  const page=await browser.newPage(); await page.setViewport({width,height:width===390?844:900});
  const errors=[]; page.on('response', response=>{if(response.status()===404) errors.push('404 '+new URL(response.url()).pathname);});page.on('pageerror',e=>errors.push(e.message));
  page.on('console',m=>{if(m.type()==='error') errors.push(m.text().slice(0,300));});
  await page.setRequestInterception(true);
  page.on('request',async request=>{
   const path=new URL(request.url()).pathname;
   if(path==='/basyrix/config') return request.respond({status:200,contentType:'application/json',body:JSON.stringify({googleApiKey:'',cesiumToken:'',connections:[]})});
   if(path==='/basyrix/fleet') return request.respond({status:200,contentType:'application/json',body:JSON.stringify({scope:'tenant',totals:{scans:128,compromised:3,suspicious:7},countries:[{country:'GB',scans:84,compromised:2,suspicious:4},{country:'US',scans:44,compromised:1,suspicious:3}]})});
   return request.continue();
  });
  await page.goto('http://localhost:4173/?welcome=0',{waitUntil:'domcontentloaded',timeout:60000});
  await page.waitForSelector('#basyrix-console',{timeout:60000});
  await page.waitForFunction(()=>/Ready\./.test(document.querySelector('#bx-command-result')?.textContent),{timeout:120000});
  await page.waitForSelector('#loading-screen.hidden',{timeout:120000});
  await new Promise(resolve=>setTimeout(resolve,1000));
  await page.keyboard.press('Escape');
  await page.click('#basyrix-console summary');
  await page.type('#bx-query','FLIR'); await page.click('#bx-command button[type=submit]');
  await page.waitForFunction(()=>document.querySelector('#bx-command-result')?.textContent==='Applied: FLIR');
  await page.$eval('#bx-query', el=>el.value='normal'); await page.click('#bx-command button[type=submit]');
  await page.waitForFunction(()=>document.querySelector('#bx-command-result')?.textContent==='Applied: normal');
  await page.$eval('#bx-query', el=>el.value='reset globe'); await page.click('#bx-command button[type=submit]');
  await page.waitForFunction(()=>document.querySelector('#bx-command-result')?.textContent==='Applied: reset globe',{timeout:15000}).catch(async e=>{console.log(await page.evaluate(()=>({status:document.querySelector('#bx-command-result').textContent,height:window.__godsEyeView?.viewer?.camera.positionCartographic.height})),errors);await page.screenshot({path:out+'/failure.png'});throw e;});
  await new Promise(resolve=>setTimeout(resolve,2000));
  const result=await page.evaluate(()=>({overflow:document.documentElement.scrollWidth>innerWidth,panel:document.querySelector('#basyrix-console').getBoundingClientRect().toJSON(),fleet:document.querySelector('#bx-fleet-totals').textContent,ready:window.__godsEyeView?.viewer?.scene?.globe?.show,style:document.querySelector('#active-style-name')?.textContent,errors:document.querySelector('#loading-screen .loader-status')?.textContent}));
  if(result.overflow) throw Error('Horizontal overflow at '+width);
  if(!result.fleet.includes('128')) throw Error('Fleet not loaded');
  const fixturePath=`${out}/own-building.geojson`;
  await writeFile(fixturePath,JSON.stringify({type:'FeatureCollection',features:[{type:'Feature',properties:{name:'Own building',height:30},geometry:{type:'Polygon',coordinates:[[[-.1,51.5],[-.099,51.5],[-.099,51.501],[-.1,51.501],[-.1,51.5]]]}}]}));
  const fileInput=await page.$('#bx-import'); await fileInput.uploadFile(fixturePath);
  await page.waitForFunction(()=>document.querySelector('#bx-import-status')?.textContent.includes('1 features imported'),{timeout:20000}).catch(async e=>{console.log(await page.$eval('#bx-import-status',el=>el.textContent),errors);throw e;});
  await page.click('#bx-clear-import');
  await page.$eval('#bx-query', el=>el.value='reset globe'); await page.click('#bx-command button[type=submit]');
  await new Promise(resolve=>setTimeout(resolve,2000));
  await page.screenshot({path:`${out}/godseye-${width}.png`});
  await writeFile(`${out}/godseye-${width}.json`,JSON.stringify({result,errors},null,2));
  console.log(JSON.stringify({width,result,errors})); await page.close();
 }
} finally {await browser.close();}
process.exit(0);
