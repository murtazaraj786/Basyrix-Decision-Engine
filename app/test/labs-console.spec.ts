/** Browser contract against the pinned official console, enabled by run-console.sh. */
import { expect, test } from '@playwright/test';
import { allowedConsolePath, consoleHtml, consoleTarget } from '../../frontends/labs/src/console';
const id='12345678-1234-1234-1234-123456789abc';
test.skip(!process.env.FLOCI_CONSOLE_AWS_URL, 'Requires the production wrapper image');
for(const provider of ['aws','gcp','azure','oci'] as const) for(const width of [1440,390]) test(`native ${provider} console loads and keeps browser requests scoped at ${width}px`,async({page})=>{
 await page.setViewportSize({width,height:900});
 const failures:string[]=[]; page.on('pageerror',error=>failures.push(error.message));
 await page.route('https://sandbox.basyrix.com/**',async route=>{
  const target=consoleTarget(new Request(route.request().url(),{headers:route.request().headers()}));
  if(!target || !allowedConsolePath(target.url.pathname,provider)){failures.push(route.request().url());return route.fulfill({status:400,body:'Missing session'});}
  const upstream=await fetch(process.env[`FLOCI_CONSOLE_${provider.toUpperCase()}_URL`]+target.url.pathname+target.url.search);
  const type=upstream.headers.get('content-type')||'';
  let body:string|Buffer=Buffer.from(await upstream.arrayBuffer());
  if(type.includes('text/html'))body=consoleHtml(body.toString(),id,provider);
  if(target.url.pathname==='/api/clouds')body=JSON.stringify(JSON.parse(body.toString()).filter((cloud:{id:string})=>cloud.id===provider));
  await route.fulfill({status:upstream.status,contentType:type,body});
 });
 const exercise={id:provider+'-lab',provider,title:provider.toUpperCase()+' practice',track:'Cloud security',level:'Beginner',minutes:20,brief:'Console practice',objectives:[]};
 const session={id,exercise_id:exercise.id,status:'active',exercise,score:0,actions:[],results:{score:0,passed:0,total:0,objectives:[],complete:false}};
 await page.route('**/api/labs**',route=>{const path=new URL(route.request().url()).pathname;return route.fulfill({json:path.endsWith('/pricing')?{options:[]}:path==='/api/labs'&&route.request().method()==='GET'?{exercises:[exercise],sessions:[]}:session});});
 await page.goto('/labs.html');
 await page.getByRole('button',{name:'Start lab'}).click();
 await page.getByRole('button',{name:'Open cloud console'}).click();
 const consoleFrame=page.frameLocator('#cloudConsole');
 await expect(consoleFrame.locator('body')).toContainText('Runtime reachable',{timeout:15000});
 if(width===390) await consoleFrame.getByRole('button',{name:'Expand sidebar',exact:true}).click();
 await consoleFrame.getByRole('link',{name:'Storage',exact:true}).click();
 if(width===390) await consoleFrame.getByRole('button',{name:'Collapse sidebar',exact:true}).click();
 await expect(consoleFrame.getByRole('button',{name:/Create bucket|Create container/}).first()).toBeVisible();
 await page.waitForTimeout(1000);
 await page.screenshot({path:`/tmp/basyrix-native-console-${provider}-${width}.png`,fullPage:true});
 expect(failures).toEqual([]);
 await expect(page.locator('body')).not.toContainText('Missing session');
});
