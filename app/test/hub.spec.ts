import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
const catalog=JSON.parse(readFileSync(new URL('../../integrations/catalog.json',import.meta.url),'utf8'));
for(const width of [1440,390]){
 test(`marketplace and connector setup at ${width}px`,async({page})=>{
  await page.setViewportSize({width,height:900});const errors:string[]=[];page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/auth/me',r=>r.fulfill({json:{kind:'session'}}));await page.route('**/auth/profile',r=>r.fulfill({json:{user:{email:'qa@example.invalid'}}}));
  await page.route('**/hub/v1/**',async r=>{const path=new URL(r.request().url()).pathname;const body=path.endsWith('/catalog')?catalog:path.endsWith('/me')?{paid:true,enterprise:true,atlas_deploy:true,profile:null}:path.endsWith('/connections')?{connections:[]}:path.endsWith('/marketplace')?{items:[],next_offset:null}:{items:[]};await r.fulfill({json:body});});
  await page.goto('/marketplace.html');await expect(page.locator('#cards article')).toHaveCount(100);
  await page.getByRole('searchbox',{name:'Search marketplace'}).fill('Okta');await expect(page.locator('#cards article')).toHaveCount(1);
  await page.getByRole('button',{name:'View setup',exact:true}).click();
  await expect(page.locator('#detail')).toBeVisible();await expect(page.locator('#detail-body')).toContainText('Okta');await page.getByRole('button',{name:'Close details'}).click();
  await page.getByRole('tab',{name:'Community',exact:true}).click();await expect(page.locator('#cards')).toContainText('No public releases');
  await page.getByRole('button',{name:'Your creator page'}).click();await page.getByLabel('Handle',{exact:true}).fill('qa-builder');await expect(page.locator('#detail')).toBeVisible();await page.keyboard.press('Escape');
  await page.keyboard.press('Control+k');await page.getByRole('searchbox',{name:'Find an app or workspace'}).fill('Atlas');await expect(page.locator('#appmenu .appmenu-item:visible')).toHaveCount(1);await expect(page.locator('#appmenu .appmenu-item:visible')).toContainText('Response Atlas');await page.keyboard.press('Escape');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  await page.goto('/connectors.html');await expect(page.getByText('No connections yet.',{exact:false})).toBeVisible();await page.getByRole('button',{name:'Add connection',exact:true}).click();await expect(page.locator('#detail')).toBeVisible();
  await expect(page.locator('#detail')).toContainText('Entra');expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);expect(errors).toEqual([]);
 });
}
