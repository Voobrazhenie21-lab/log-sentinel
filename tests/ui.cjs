const {chromium}=require('playwright'),assert=require('node:assert'),fs=require('node:fs'),{spawn}=require('node:child_process'),os=require('node:os'),path=require('node:path');
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'sentinel-tests-'));
const start=()=>spawn('python',['gui.py','--no-browser'],{env:{...process.env,LOCALAPPDATA:tmp}});
let app=start(),browser;
async function endpoint(){return new Promise(res=>app.stdout.once('data',s=>res(String(s).trim())))}
(async()=>{
try{
 const url=endpoint();
 browser=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium',args:['--no-sandbox']});
 const p=await browser.newPage({viewport:{width:1440,height:980}});
 p.setDefaultTimeout(3800);let errors=[];p.on('pageerror',e=>{console.log(e);errors.push(e)});
 p.on('console',m=>{if(m.type()==='error')console.log(m.text().slice(0,240))});
 await p.goto(await url);
 await p.waitForSelector('tbody tr');
 await p.screenshot({path:'Overview.png'});
 await p.click('.target');assert.equal(await p.textContent('#total'),'4');
 await p.click('[data-name=HIGH]:is(button)');assert.equal(await p.textContent('#total'),'1');
 await p.click('.cell');assert(await p.isVisible('#detail pre'));await p.keyboard.press('Escape');
 await p.click('#clear');await p.click('#next');assert.equal(await p.locator('tbody tr').count(),1);
 await p.fill('#query','zzz');assert(await p.isVisible('#empty'));await p.click('#clear');
 const tab=i=>p.locator('.tab').nth(i).click();
 await tab(2);assert.equal(await p.locator('.node').count(),4);
 await p.click('.node');assert.equal(await p.textContent('#total'),'4');
 await tab(3);assert.equal(await p.locator('.eventRow').count(),11);
 console.log(await p.locator('time').allTextContents());await p.click('#order');
 await p.click('#bookmark');await p.fill('#caseName','Учебное расследование');await p.fill('#note','Учебный пример. Сравнить данные узлов и уточнить часовые пояса журналов.');
 await p.click('#commit');await p.waitForSelector('#editor',{state:'hidden'});
 const [pdf]=await Promise.all([p.waitForEvent('download'),p.click('#pdf')]);await pdf.saveAs('Report.pdf');
 await p.click('#open');await p.setInputFiles('#files',['linux_auth.log','apache_access.log','windows_security_events.json'].map(s=>'samples/'+s));
 await p.waitForSelector('#importer',{state:'hidden'});assert.equal(await p.textContent('#total'),'10');
 await tab(3);await p.selectOption('#timeMode','events');assert.equal(await p.locator('.eventRow').count(),25);
 await p.click('#nextTime');assert.equal(await p.locator('.eventRow').count(),5);
 await p.click('#previousTime');await p.click('#lang');await p.click('#theme');
 assert.equal(await p.textContent('#title'),'Timeline');await p.waitForTimeout(250);await p.screenshot({path:'Timeline.png'});
 const [d]=await Promise.all([p.waitForEvent('download'),p.click('#save')]);const file=await d.path();assert.equal(JSON.parse(fs.readFileSync(file)).timeline.length,30);
 app.kill();app=start();await p.goto(await endpoint());await p.waitForSelector('tbody tr');
 assert.equal(await p.textContent('#title'),'Report overview');
 assert.equal(await p.getAttribute('html','data-theme'),'light');
 console.log('Cyrillic text in English mode:',(await p.innerText('body')).match(/[^\n]*[А-Яа-я]+[^\n]*/g));
 await tab(4);await p.click('.caseRow .btn');await p.click('#bookmark');assert((await p.inputValue('#note')).startsWith('Учебный'));
 await p.click('#copyCase');await tab(4);await p.waitForSelector('.caseRow:nth-child(2)');p.on('dialog',dialog=>dialog.accept());await p.click('.caseRow .warning');
 await p.waitForSelector('.caseRow:nth-child(2)',{state:'hidden'});
 await p.click('#lang');await p.click('#theme');await tab(0);
 for(const width of [320,375,768,1024,1280]){
  await p.setViewportSize({width,height:840});await p.click('#reset');
  for(const i of [0,1,2,3,4]){
   await tab(i);const w=await p.evaluate(()=>document.body.scrollWidth);if(w!==width)console.log('overflow',width,w,i);
   assert(w===width)
  }
  await tab(0);if(width===375)await p.screenshot({path:'/tmp/mobile2.png'});
 }
 const q=await browser.newPage();q.setDefaultTimeout(3500);q.on('pageerror',e=>errors.push(e));
 await q.route('http://127.0.0.1/preview',route=>route.fulfill({path:'Log-Sentinel.html',contentType:'text/html'}));
 await q.goto('http://127.0.0.1/preview');await q.click('#open');
 await q.setInputFiles('#files',{name:'bad.json',mimeType:'application/json',buffer:Buffer.from('{')});await q.waitForSelector('#error:not(:empty)');
 await q.setInputFiles('#files',{name:'output.json',mimeType:'application/json',buffer:fs.readFileSync(file)});
 await q.waitForSelector('#importer',{state:'hidden'});assert.equal(await q.textContent('#total'),'10');
 await q.click('#bookmark');await q.click('#commit');await q.waitForSelector('#editor',{state:'hidden'});
 await q.reload();await q.locator('.tab').last().click();await q.click('.caseRow button');await q.waitForSelector('#results',{state:'visible'});
 assert.equal(await q.textContent('#total'),'10');
 await q.click('#lang');await q.click('#theme');
 const [en]=await Promise.all([q.waitForEvent('download'),q.click('#pdf')]);assert(fs.statSync(await en.path()).size>10000);
 assert.equal(errors.length,0);console.log('PASS')
}finally{app.kill();if(browser)await browser.close()}
})();
