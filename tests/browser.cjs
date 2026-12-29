// Linux UI smoke test. Requires Playwright with Chromium, optionally AXE_CHECK=1 and axe-core.
const {chromium}=require(process.env.PW_MODULE||'playwright');
const {randomBytes}=require('node:crypto');
const {spawn}=require('node:child_process');
const os=require('node:os'),path=require('node:path');
const fs=require('node:fs'),assert=require('node:assert/strict');
const run=async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tg-web-'));
 const server=spawn(process.argv[2]||'./build/tunnel-gateway-x64',['-listen','127.0.0.1:28483','-data-dir',dir],{stdio:'ignore'});
 const browser=await chromium.launch({headless:true});
 try{
 const ctx=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1400,height:900},locale:'zh-CN'});
 const page=await ctx.newPage(); page.setDefaultTimeout(4500);
 const problems=[];
 page.on('pageerror',e=>problems.push(e.message));
 const pic=name=>page.screenshot({path:'build/'+name+'.png',fullPage:true});
 async function audit(view){
 if(process.env.AXE_CHECK){
  if(!await page.evaluate(()=>!!globalThis.axe))await page.evaluate(fs.readFileSync(require.resolve('axe-core/axe.min.js'),'utf8'));
  const issues=await page.evaluate(async()=> (await axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}})).violations.map(v=>[v.id,v.nodes.map(x=>x.target[0]).slice(0,10)]));
  console.log('axe',view,JSON.stringify(issues));assert.deepEqual(issues,[])
 }
 }
 let url='https://127.0.0.1:28483/';
 for(let i=0;i<100&&!fs.existsSync(path.join(dir,'gateway.crt'));i++)await new Promise(resolve=>setTimeout(resolve,50));
 assert.equal(server.exitCode,null);
 const code=fs.readFileSync(path.join(dir,'bootstrap.token'),'utf8').trim();
 const account='labtester', pass=randomBytes(24).toString('hex');
 async function login(first=false){
 await page.waitForSelector('#gate');
 if(first){await pic('setup');await audit('setup');assert.equal(await page.locator('#code-box').isVisible(),false)}
 await page.fill('#name',account); await page.fill('#pass',pass);
 if(first) await page.fill('#again',pass);
 await page.click('#account [type=submit]');await page.waitForSelector('#console');
 }
 await page.goto(url+(code?'#setup='+code:''));
 await login(Boolean(code));
 assert.equal(page.url(),url);await pic('home');
 await page.click('[data-page=servers]');
 if((await page.locator('#rows tr').count())===0){
  await page.click('#add');
  await page.fill('#s-name','集成测试机');await page.fill('#s-host','127.0.0.1');await page.fill('#s-port','29482');
  await page.fill('#s-user','lab');await page.fill('#s-pass',randomBytes(24).toString('hex'));
  await page.fill('#s-fp','SHA256:'+'A'.repeat(43));await page.check('#s-trust');
  await page.click('#server-form .primary');await page.waitForSelector('#rows tr');
 }
 await page.click('#add');
 const jump=await page.locator('#s-jump option').last().getAttribute('value');
 assert(jump);
 await page.selectOption('#s-jump',jump);
 await page.fill('#s-name','内网 SSH');await page.fill('#s-host','127.0.0.1');await page.fill('#s-port','42222');
 await page.fill('#s-user','lab');
 await page.fill('#s-fp','SHA256:'+'B'.repeat(43));await page.check('#s-trust');
 await page.waitForSelector('#notice',{state:'hidden'});
 await pic('jump-server');await audit('jump-server');
 await page.setViewportSize({width:390,height:844});
 await page.waitForSelector('#jump-note');
 assert(await page.evaluate(()=>document.querySelector('#server').scrollWidth<=document.querySelector('#server').clientWidth));
 await pic('jump-mobile');await audit('jump-mobile');
 await page.setViewportSize({width:1400,height:900});
 await page.fill('#s-pass',randomBytes(24).toString('hex'));
 await page.click('#server-form .primary');
 await page.waitForSelector('#rows tr:nth-child(2)');
 await page.click('[data-page=tunnels]');
 if((await page.locator('#rows tr').count())===0){
  await page.click('#add');await page.fill('#t-name','数据库 · 内网测试');
  assert.match(await page.locator('#preview').textContent(),/集成测试机 → 内网 SSH/);
  await page.fill('#t-target','10.81.0.11');await page.fill('#t-port','33306');await page.fill('#t-dest','3306');await page.uncheck('#t-enabled');
  await pic('form');await audit('form');
  await page.click('#tunnel-form .primary');await page.waitForSelector('#rows tr');
 }
 await page.waitForSelector('#notice',{state:'hidden'});await pic('dashboard');await audit('dashboard');
 await page.fill('#search','no-such-rule');await page.waitForSelector('#empty');
 await page.click('#first');await page.waitForSelector('#rows tr');
 await page.click('[data-action=edit]');await page.waitForSelector('#tunnel[open]');await page.keyboard.press('Escape');
 await page.waitForSelector('#tunnel',{state:'hidden'});
 await page.click('[data-action=inspect]');await page.click('#inspect button');
 await page.setViewportSize({width:390,height:844});await pic('mobile');await audit('mobile');
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 await page.click('[data-action=edit]');await pic('mobile-form');await page.keyboard.press('Escape');
 await page.click('[data-page=help]');await page.waitForSelector('#help');
 await page.click('[data-page=tunnels]');await page.click('#logout');await page.waitForSelector('#gate');await pic('mobile-login');await audit('login');
 await login();await audit('home');
 await page.click('[data-action=delete]');await page.waitForSelector('#confirm');
 assert.equal(await page.evaluate(()=>document.activeElement.value),'cancel');
 await page.click('#accept');await page.waitForSelector('#empty');
 await page.setViewportSize({width:1400,height:900});
 await page.click('#batch-open');
 assert.equal(await page.evaluate(()=>document.activeElement.id),'b-server');
 await page.keyboard.press('Escape');
 assert.equal(await page.evaluate(()=>document.activeElement.id),'batch-open');
 await page.click('#batch-open');
 await page.click('#b-apply');
 assert.equal(await page.evaluate(()=>document.activeElement.id),'b-sources');
 await page.fill('#b-sources','127.0.0.1');
 await page.selectOption('#b-host','127.0.0.1');
 await page.fill('#b-rows','13306 10.81.0.11:3306\n13306 10.81.0.12:3306');
 await page.click('#b-apply');
 await page.waitForSelector('#b-rows[aria-invalid=true]');
 assert.match(await page.locator('#b-error').textContent(),/第 2 行/);
 await audit('batch-error');
 const pairs='13306\t10.81.0.11:3306\n16379\t10.81.0.11:6379\n23306\t10.81.0.12:3306\n26379\t10.81.0.12:6379';
 await page.fill('#b-rows',pairs);await page.uncheck('#b-enabled');
 await page.click('#b-apply');await page.waitForSelector('#b-review');
 assert.match(await page.locator('#b-overview').textContent(),/集成测试机 → 内网 SSH/);
 assert.equal(await page.locator('#b-list li').count(),4);
 assert.equal(await page.locator('#rows tr').count(),0);
 assert.equal(await page.evaluate(()=>document.activeElement.id),'b-heading');
 await audit('batch-preview');
 await page.click('#b-back');
 assert.equal(await page.inputValue('#b-rows'),pairs);
 await page.setViewportSize({width:390,height:844});
 await page.waitForSelector('#notice',{state:'hidden'});
 await pic('batch-mobile');await audit('batch-mobile');
 assert(await page.evaluate(()=>document.querySelector('#batch').scrollWidth<=document.querySelector('#batch').clientWidth));
 await page.click('#b-apply');await page.waitForSelector('#b-review');
 await pic('batch-mobile-review');await audit('batch-mobile-review');
 await page.click('#b-apply');await page.waitForSelector('#rows tr:nth-child(4)');
 assert.equal(await page.locator('#rows tr').count(),4);
 assert.equal(await page.locator('#rows .stopped').count(),4);
 for(let i=0;i<4;i++){
  await page.locator('[data-action=delete]').first().click();
  await page.click('#accept');
  await page.waitForFunction(n=>document.querySelectorAll('#rows tr').length===n,3-i);
 }
 await page.waitForSelector('#empty');
 console.log('UI: batch field errors, preview, focus, mobile back/edit + save and delete passed');
 await page.click('[data-page=servers]');
 await page.locator('#rows tr').filter({hasText:'内网 SSH'}).locator('[data-action=delete]').click();
 await page.click('#accept');
 await page.waitForFunction(()=>document.querySelectorAll('#rows tr').length===1);
 await page.click('[data-action=delete]');await page.click('#accept');await page.waitForSelector('#empty');
 assert.deepEqual(problems,[]);
 console.log('UI: setup/login/server/tunnel/filter/edit/escape/details/help/mobile/logout/delete passed');
 }finally{server.kill();await browser.close();fs.rmSync(dir,{recursive:true,force:true})}
};run().catch(e=>{console.error(e);process.exitCode=1})
