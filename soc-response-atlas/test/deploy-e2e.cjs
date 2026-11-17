// Real browser, fixture-only Azure responses. Never calls a cloud subscription.
const {chromium,expect}=require('@playwright/test');
const {mkdirSync}=require('node:fs');
const base=process.env.BASE||'http://127.0.0.1:4321',out=process.argv[2]||'atlas-deploy-evidence';
mkdirSync(out,{recursive:true});
(async()=>{const browser=await chromium.launch({executablePath:process.env.CHROME_BIN});try{
 for(const width of [1440,390]){
 const context=await browser.newContext({viewport:{width,height:1000},acceptDownloads:true});const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));let approved=0,validations=0,templates=[];
 await page.route('**/hub/v1/**',async route=>{const q=route.request();const path=new URL(q.url()).pathname;let body={};let status=200;
 if(path.endsWith('/me'))body={atlas_deploy:true};
 else if(path.endsWith('/connections'))body={connections:[{id:'azure-fixture',label:'Disposable test workspace',status:'ready'}]};
 else if(path.endsWith('/prepare')){templates=q.postDataJSON().templates;body={deployment:{id:'deploy-fixture',digest:'reviewed-template-digest'},template:{resources:templates.flatMap(t=>t.resources)},target:{subscription_id:'fixture-subscription',resource_group:'fixture-rg',workspace:'fixture-workspace'},expires_ms:Date.now()+900000};}
 else if(path.endsWith('/validate')){validations++;body=validations===1?{state:'validating',phase:'what_if'}:{state:'validated',preview:{rules_enabled:false,changes:[{change_type:'Create',resource_id:'fixture-rule'}]}};if(validations===1)status=202;}
 else if(path.endsWith('/confirm')){expect(q.postDataJSON()).toEqual({digest:'reviewed-template-digest',confirm:true});approved++;body={state:'submitted'};}
 else if(path.endsWith('/deployments'))body={deployments:approved?[{id:'deploy-fixture',state:'submitted',created_ms:Date.now()}]:[]};
 await route.fulfill({status,json:body});});
 await page.goto(base+'/detections?source=secops');await expect(page.locator('#atlas-context')).toContainText('Opened from secops');
 await page.getByRole('button',{name:'Load sample report'}).click();await expect(page.locator('#gen-status')).toContainText('3 rules generated');
 await page.getByRole('button',{name:'Review deployment',exact:true}).click();await expect(page.locator('#deploy-target')).toContainText('fixture-workspace');expect(templates).toHaveLength(3);for(const t of templates)expect(t.resources[0].properties.enabled).toBe(false);expect(approved).toBe(0);
 const dl=page.waitForEvent('download');await page.getByRole('button',{name:'Download ARM for repository'}).click();expect((await dl).suggestedFilename()).toBe('atlas-sentinel.rules.arm.json');
 await page.getByRole('button',{name:'Validate and preview Azure changes'}).click();await expect(page.locator('#deploy-confirm')).toBeDisabled();await expect(page.locator('#deploy-consent')).toBeEnabled({timeout:15000});expect(approved).toBe(0);
 await expect(page.locator('#deploy-confirm')).toBeDisabled();await page.locator('#deploy-consent').check();await expect(page.locator('#deploy-confirm')).toBeEnabled();
 await page.locator('#atlas-deploy').screenshot({path:`${out}/atlas-deploy-${width}.png`});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
 await page.getByRole('button',{name:'Deploy disabled rules',exact:true}).click();await expect(page.locator('#deploy-status')).toContainText('submitted');expect(approved).toBe(1);await expect(page.locator('#deploy-confirm')).toBeDisabled();expect(errors).toEqual([]);await context.close();
 }
}finally{await browser.close()}})().catch(e=>{console.error(e);process.exitCode=1});
