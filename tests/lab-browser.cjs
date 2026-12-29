// Run only from integration.sh with a disposable fixture, never on an installed gateway.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {chromium}=require(process.env.PW_MODULE||'playwright');
assert.equal(process.env.TG_LOCAL_ADMIN,'1');
assert.match(process.cwd(),/^\/tmp\/tg-suite\.[A-Za-z0-9]+$/);
assert.equal(fs.readFileSync('/proc/1/comm','utf8').trim(),'bash');
const main=async()=>{
 const browser=await chromium.launch({headless:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:970},ignoreHTTPSErrors:true,locale:'zh-CN'});
  page.setDefaultTimeout(12000);
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  const pic=name=>page.screenshot({path:'screens/'+name+'.png'});
  const save=()=>page.click('#b-apply');
  await page.goto('https://127.0.0.1:18443/');
  await page.fill('#name','labadmin');
  await page.fill('#pass',fs.readFileSync(0,'utf8'));
  await page.click('#account [type=submit]');
  await page.waitForSelector('#batch-open');
  assert.equal(await page.locator('#rows tr').count(),0);
  if(process.env.TG_JUMP==='1'){
   await page.click('[data-page=servers]');
   const leaf=page.locator('#rows tr').filter({hasText:'内网 SSH'});
   const parent=page.locator('#rows tr').filter({hasText:'网关直连'});
   await parent.locator('[data-action=edit]').click();
   assert.equal(await page.locator('#s-jump option').count(),1);
   await page.keyboard.press('Escape');
   await leaf.locator('[data-action=edit]').click();
   const jump=await page.inputValue('#s-jump');
   const fingerprint=await page.inputValue('#s-fp');
   assert(jump&&fingerprint);
   assert.match(await page.locator('#jump-note').textContent(),/云跳板机/);
   await page.selectOption('#s-jump','');
   assert.equal(await page.inputValue('#s-fp'),'');
   assert.equal(await page.isChecked('#s-trust'),false);
   await page.selectOption('#s-jump',jump);
   await page.click('#probe');
   await page.waitForFunction(fp=>document.querySelector('#s-fp').value===fp,fingerprint);
   await page.check('#s-trust');
   await page.click('#server-form .primary');
   await page.waitForSelector('#server',{state:'hidden'});
   await leaf.locator('[data-action=test]').click();
   await page.waitForFunction(()=>document.querySelector('#notice').textContent==='SSH 连接成功');
   await page.click('[data-page=tunnels]');
   console.log('PASS browser parent selection, descendant exclusion, host key refetch and nested login');
  }
  await page.click('#batch-open');
  if(process.env.TG_JUMP==='1'){
   assert.match(await page.locator('#b-server option:checked').textContent(),/内网 SSH.*云跳板机/);
  }
  await page.fill('#b-sources','10.80.0.31,10.80.0.32');
  const original=fs.readFileSync('original.txt','utf8').trim();
  const alternate=fs.readFileSync('alternate.txt','utf8').trim();
  await page.fill('#b-rows',original);
  await save();
  await page.waitForSelector('#b-rows[aria-invalid=true]');
  const error=await page.locator('#b-error').textContent();
  assert.match(error,/10\.80\.0\.10:3306/);
  assert.match(error,/10\.80\.0\.10:6379/);
  assert.equal(await page.locator('#rows tr').count(),0);
  await pic('conflicts');
  await page.fill('#b-rows',alternate);
  await pic('pairs');
  await save();
  await page.waitForSelector('#b-review');
  if(process.env.TG_JUMP==='1'){
   assert.match(await page.locator('#b-overview').textContent(),/云跳板机 → 内网 SSH/);
  }
  assert.equal(await page.locator('#b-list li').count(),4);
  const actual=await page.locator('#b-list li').allTextContents();
  assert.deepEqual(actual,alternate.split(/\r?\n/).map(r=>r.trim().split(/\s+/).join(' → ')));
  await pic('preview');
  await save();
  await page.waitForSelector('#rows tr:nth-child(4)');
  await page.waitForSelector('#notice',{state:'hidden',timeout:9000});
  await page.waitForFunction(()=>document.querySelectorAll('#rows .ready').length===4);
  await pic('ready');
  assert.deepEqual(errors,[]);
  console.log('PASS Chromium paste, both port conflicts, corrected preview, save and 4 ready rules');
 }finally{await browser.close()}
};
main().catch(e=>{console.error(e);process.exitCode=1});
