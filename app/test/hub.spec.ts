import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {mkdirSync} from 'node:fs';
const catalog=JSON.parse(readFileSync(resolve(process.cwd(),'../integrations/catalog.json'),'utf8'));
for(const width of [1440,390]){
 test(`marketplace and connector setup at ${width}px`,async({page})=>{
  await page.setViewportSize({width,height:900});const errors:string[]=[];page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/auth/me',r=>r.fulfill({json:{kind:'session'}}));await page.route('**/auth/profile',r=>r.fulfill({json:{user:{email:'qa@example.invalid'}}}));
  await page.route('**/hub/v1/**',async r=>{const path=new URL(r.request().url()).pathname;const body=path.endsWith('/catalog')?catalog:path.endsWith('/me')?{paid:true,enterprise:true,atlas_deploy:true,profile:null}:path.endsWith('/connections')?{connections:[]}:path.endsWith('/marketplace')?{items:[],next_offset:null}:{items:[]};await r.fulfill({json:body});});
  await page.goto('/marketplace.html');await expect(page.locator('#cards article')).toHaveCount(24);await page.getByRole('button',{name:'Show more recipes'}).click();await expect(page.locator('#cards article')).toHaveCount(48);
  mkdirSync('hub-evidence',{recursive:true});await page.screenshot({path:`hub-evidence/marketplace-${width}.png`,fullPage:true});
  await page.getByRole('searchbox',{name:'Search marketplace'}).fill('Okta System Log');await expect(page.locator('#cards article')).toHaveCount(1);
  await page.getByRole('button',{name:'View setup',exact:true}).click();
  await expect(page.locator('#detail')).toBeVisible();await expect(page.locator('#detail-body')).toContainText('Okta');await page.getByRole('button',{name:'Close details'}).click();
  await page.getByRole('tab',{name:'Community',exact:true}).click();await expect(page.locator('#cards')).toContainText('No public releases');
  await page.getByRole('button',{name:'Your creator page'}).click();await page.getByLabel('Handle',{exact:true}).fill('qa-builder');await expect(page.locator('#detail')).toBeVisible();await page.keyboard.press('Escape');
  await page.keyboard.press('Control+k');await page.getByRole('searchbox',{name:'Find an app or workspace'}).fill('Atlas');await expect(page.locator('#appmenu .appmenu-item:visible')).toHaveCount(1);await expect(page.locator('#appmenu .appmenu-item:visible')).toContainText('Response Atlas');await page.keyboard.press('Escape');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  await page.goto('/connectors.html');await expect(page.locator('#connection-list')).toBeVisible();await page.screenshot({path:`hub-evidence/connectors-${width}.png`,fullPage:true});await page.getByRole('button',{name:'Add connection',exact:true}).click();await expect(page.locator('#detail')).toBeVisible();
  await expect(page.locator('#detail')).toContainText('Entra');expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);expect(errors).toEqual([]);
 });
}
for(const width of [1440,390]){
 test(`native KQL and scheduled detection review at ${width}px`,async({page})=>{
  await page.setViewportSize({width,height:1000});let azureQueries=0,created=0,enabled=0,tested=0;const errors:string[]=[];page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept());
  await page.route('**/siem/v1/**',r=>{const p=new URL(r.request().url()).pathname;return r.fulfill({json:p.endsWith('/schema')?{columns:['EventId','Title','Severity']}:p.endsWith('/saved')?{queries:[]}:p.endsWith('/sources')?{sources:[]}:{columns:['EventId','Title'],rows:[{EventId:'local-event',Title:'Local evidence'}],dialect:'bounded-kql-v1'}})});
  await page.route('**/hub/v1/**',r=>{const q=r.request();const p=new URL(q.url()).pathname;if(p.endsWith('/connections'))return r.fulfill({json:{connections:[{id:'azure-owned',provider:'azure-sentinel',label:'Customer workspace',status:'ready',config:JSON.stringify({workspace_id:'44444444-4444-4444-4444-444444444444'})}]}});if(p.endsWith('/query/azure')){azureQueries++;return r.fulfill({json:{columns:['EventId','Title'],rows:[{EventId:'azure-event',Title:'Native Azure evidence'}],dialect:'azure-native-kql'}})}if(p.endsWith('/detections')&&q.method()==='POST'){created++;expect(q.postDataJSON().name).toBe('High severity events');return r.fulfill({status:201,json:{id:'detection-1'}})}if(p.endsWith('/test')){tested++;return r.fulfill({json:{matches:2,would_alert:true}})}if(p.endsWith('/enabled')){expect(tested).toBe(1);enabled++;return r.fulfill({json:{status:'enabled'}})}return r.fulfill({json:{detections:created?[{id:'detection-1',name:'High severity events',query:'Logs | take 100',frequency_ms:300000,lookback_ms:3600000,threshold:1,severity:'high',revision:1,tested:tested?1:0,status:enabled?'enabled':'paused'}]:[]}})});
  await page.goto('/secops-search.html');await expect(page.locator('#queryEngine option')).toHaveCount(2);await page.locator('#queryEngine').selectOption('azure-owned');await page.locator('#query').fill('SecurityEvent | where Computer has "host" | take 10');await page.getByRole('button',{name:'Run query',exact:true}).click();await expect(page.locator('#rows')).toContainText('Native Azure evidence');expect(azureQueries).toBe(1);await page.getByRole('button',{name:'Inspect',exact:true}).click();await expect(page.locator('#promote')).toBeDisabled();await page.getByRole('button',{name:'Close',exact:true}).click();
  await page.locator('#queryEngine').selectOption('local');await page.locator('#query').fill('Logs | take 100');await page.locator('#detectionName').fill('High severity events');await page.getByRole('button',{name:'Create disabled detection'}).click();await expect(page.locator('#detectionList')).toContainText('paused');expect(enabled).toBe(0);await page.getByRole('button',{name:'Test without alerting'}).click();await expect(page.locator('#detectionStatus')).toContainText('No alert was created');await page.getByRole('button',{name:'Enable',exact:true}).click();await expect(page.locator('#detectionList')).toContainText('enabled');expect(enabled).toBe(1);
  await page.locator('#scheduled').screenshot({path:`hub-evidence/detections-${width}.png`});expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);expect(errors).toEqual([]);
 });
}
