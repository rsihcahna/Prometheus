// SPDX-License-Identifier: AGPL-3.0-only
// Offline Chromium smoke test; accepts an exported index.html, never a target URL.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp, readFile, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {resolve, join} from 'node:path';
import {pathToFileURL} from 'node:url';

const file=resolve(process.argv[2]||'');
assert(file.endsWith('.html'),'Provide an exported local HTML file');
const html=await readFile(file,'utf8');
assert(html.includes('pw-run-data'),'Requires a generated run workspace');
const browser=process.env.PROMETHEUS_QA_BROWSER||'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const profile=await mkdtemp(join(tmpdir(),'prometheus-results-browser-'));
const child=spawn(browser,['--headless=new','--disable-gpu','--disable-background-networking','--disable-extensions','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'about:blank'],{windowsHide:true,stdio:['ignore','ignore','pipe']});
let errors='',socket;
const timeout=setTimeout(()=>{child.kill();process.exitCode=2;console.error('Browser test timed out');},45000);
try{
 const endpoint=await new Promise((resolve,reject)=>{child.on('error',reject);child.on('exit',()=>reject(Error(errors)));child.stderr.on('data',b=>{errors+=b;const m=errors.match(/DevTools listening on (ws:\/\/[^\s]+)/);if(m)resolve(m[1]);});});
 socket=new WebSocket(endpoint);await new Promise((resolve,reject)=>{socket.addEventListener('open',resolve,{once:true});socket.addEventListener('error',reject,{once:true});});
 const pending=new Map(),events=[];let next=0;
 socket.addEventListener('message',e=>{const m=JSON.parse(String(e.data));if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}else events.push(m);});
 const send=(method,params={},sessionId)=>new Promise((resolve,reject)=>{const id=++next;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})}));});
 const targets=await send('Target.getTargets');const target=targets.targetInfos.find(t=>t.type==='page');
 const {sessionId}=await send('Target.attachToTarget',{targetId:target.targetId,flatten:true});
 const cmd=(method,params={})=>send(method,params,sessionId);
 await cmd('Runtime.enable');await cmd('Page.enable');await cmd('Network.enable');
 await cmd('Page.navigate',{url:pathToFileURL(file).href});
 const evaluate=async expression=>{const r=await cmd('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.exception?.description||r.exceptionDetails.text);return r.result.value;};
 await evaluate(`new Promise((resolve,reject)=>{let n=0;const t=setInterval(()=>{if(document.querySelector('#pw-summary td')){clearInterval(t);resolve(true)}else if(++n>100){clearInterval(t);reject(Error('Workspace did not initialize'))}},40)})`);
 const check=async(name,expression)=>{assert(await evaluate(expression),name);console.log('PASS '+name);};
 const click=selector=>evaluate(`document.querySelector(${JSON.stringify(selector)}).click();true`);
 await check('Run data initialized',`document.querySelector('#pw-title').textContent===JSON.parse(document.querySelector('#pw-run-data').textContent).run.program`);
 await check('Ten original themes',`document.querySelector('#pw-theme').options.length===10`);
 for(const theme of ['orange','yellow','green','blue','violet','purple','pink','white','brown','beige']){
  await evaluate(`document.querySelector('#pw-theme').value='${theme}';document.querySelector('#pw-theme').dispatchEvent(new Event('change'));true`);
  await check('Theme '+theme,`document.querySelector('#prometheus-workspace-themes').dataset.theme==='${theme}'`);
 }
 await click('#pw-mode');await check('Day mode switch',`document.querySelector('#prometheus-workspace-themes').dataset.mode==='day'`);
 await click('#pw-mode');await check('Night mode switch',`document.querySelector('#prometheus-workspace-themes').dataset.mode==='night'`);
 await evaluate(`document.querySelector('#pw-theme').value='orange';document.querySelector('#pw-theme').dispatchEvent(new Event('change'));true`);
 for(const tab of ['coverage','findings','intelligence','analysis','reports','passive','overview']){await click('[data-tab="'+tab+'"]');await check('Tab '+tab,`document.querySelector('#pw-detail').textContent.length>10`);}
 await click('[data-tab="passive"]');
 await check('Unverified passive observations and evidence references',`(()=>{const d=JSON.parse(document.querySelector('#pw-run-data').textContent);return !d.passive||!d.passive.observations.length||document.querySelector('#pw-detail').textContent.includes(d.passive.observations[0].artifact_id)&&document.querySelector('#pw-detail').textContent.includes('unverified')})()`);
 await click('[data-tab="analysis"]');
 await check('Unanalyzed coverage remains visible',`document.querySelector('#pw-detail').textContent.includes('known chunks were not analyzed')`);
 await check('Readable no-candidate headings',`(()=>{const d=JSON.parse(document.querySelector('#pw-run-data').textContent);return !d.analysis.some(a=>a.skill==='xss'&&a.status==='no_candidate')||[...document.querySelectorAll('#pw-detail summary')].some(e=>e.textContent.startsWith('XSS: No candidate - '))})()`);
 await click('[data-tab="overview"]');
 await check('Scope details stay in the webpage',`document.querySelector('#pw-detail').textContent.includes('Scope and permission source')`);
 await click('[data-key="host-0"]');await check('Host expansion',`document.querySelector('[data-key="host-0"]').getAttribute('aria-expanded')==='true'`);
 const more=await evaluate(`!!document.querySelector('[data-action="more"][data-key="host-0"]')`);
 if(more){const before=await evaluate(`document.querySelectorAll('[data-key^="endpoint-"]').length`);await click('[data-action="more"][data-key="host-0"]');await check('Show more expands endpoints',`document.querySelectorAll('[data-key^="endpoint-"]').length>${before}`);}
 await check('Flat numbering',`[...document.querySelectorAll('.pw-number')].every(e=>/^[0-9]+$/.test(e.textContent))`);
 await cmd('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
 const screenshot=process.argv[3];if(screenshot){const r=await cmd('Page.captureScreenshot',{format:'png'});await writeFile(screenshot,Buffer.from(r.data,'base64'));console.log('Screenshot: '+screenshot);}
 await cmd('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
 await check('Mobile layout fits viewport',`document.documentElement.scrollWidth<=document.documentElement.clientWidth+2`);
 const exceptions=events.filter(e=>e.method==='Runtime.exceptionThrown');assert.equal(exceptions.length,0,JSON.stringify(exceptions));
 const requests=events.filter(e=>e.method==='Network.requestWillBeSent').map(e=>e.params.request.url);assert(!requests.some(u=>/^https?:/.test(u)),'No remote HTTP requests');
 console.log('PASS zero JavaScript exceptions and zero remote HTTP requests');
}finally{clearTimeout(timeout);if(socket)socket.close();child.kill();}
