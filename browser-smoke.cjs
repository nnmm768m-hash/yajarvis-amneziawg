// SPDX-License-Identifier: GPL-3.0-or-later
// Actual file:// helper UI test. Uses only synthetic TEST-NET data;
// clipboard writes are captured in the test page, not the user's OS clipboard.
'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {pathToFileURL}=require('node:url');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {setTimeout:delay}=require('node:timers/promises');
const os=require('node:os');
const key=n=>Buffer.alloc(32,n).toString('base64');
const sample='[Interface]\nPrivateKey = '+key(1)+'\nAddress = 192.0.2.2/32\nDNS = 192.0.2.53\nJc = 4\n[Peer]\nPublicKey = '+key(2)+'\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n';
const firefox=process.argv[2]||'firefox';
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'nnmm-amnezia-ui-'));
const conf=path.join(tmp,'synthetic.conf');
const profile=path.join(tmp,'profile');fs.mkdirSync(profile);fs.writeFileSync(conf,'# vpn://SYNTHETIC_ONLY\n'+sample);
fs.writeFileSync(path.join(profile,'user.js'),'user_pref("browser.startup.homepage", "about:blank");\nuser_pref("datareporting.healthreport.uploadEnabled", false);\nuser_pref("network.captive-portal-service.enabled", false);\nuser_pref("app.update.enabled", false);\n');
const proc=spawn(firefox,['-headless','-no-remote','-profile',profile,'--remote-debugging-port','0','about:blank'],{windowsHide:true,stdio:['ignore','pipe','pipe']});
let ws;let pending=new Map();let id=0;
async function waitFor(fn,ms=5000){const end=Date.now()+ms;for(;;){const r=await fn();if(r)return r;if(Date.now()>end)throw Error('timeout');await delay(50);}}
async function send(method,params={}){const n=++id;const res=new Promise((resolve,reject)=>{const timer=setTimeout(()=>{pending.delete(n);reject(Error('BiDi response timeout: '+method));},10000);pending.set(n,{resolve:x=>{clearTimeout(timer);resolve(x);},reject:e=>{clearTimeout(timer);reject(e);}})});ws.send(JSON.stringify({id:n,method,params}));return await res;}
async function main(){
 const addr=await new Promise((resolve,reject)=>{let buf='';let timer=setTimeout(()=>reject(Error('Firefox BiDi did not start')),15000);const append=d=>{buf+=String(d);const m=/WebDriver BiDi listening on (ws:\/\/[^\s]+)/.exec(buf);if(m){clearTimeout(timer);resolve(m[1].replace(/\/$/,'')+'/session');}};proc.stdout.on('data',append);proc.stderr.on('data',append);proc.once('error',reject);proc.once('exit',code=>{clearTimeout(timer);reject(Error('Firefox exited '+code));});});
 ws=new WebSocket(addr);await once(ws,'open');ws.addEventListener('message',e=>{const x=JSON.parse(e.data);const p=pending.get(x.id);if(p){pending.delete(x.id);if(x.type==='error')p.reject(Error(x.error+': '+x.message));else p.resolve(x.result);}});
 await send('session.new',{capabilities:{alwaysMatch:{acceptInsecureCerts:false}}});
 const tree=await send('browsingContext.getTree');
 const context=tree.contexts[0].context;
 const result=await send('browsingContext.navigate',{context,url:pathToFileURL(path.join(__dirname,'import-config.html')).href,wait:'complete'});
 const evaluate=expression=>send('script.evaluate',{expression,target:{context},awaitPromise:true,resultOwnership:'root'});
 const value=async expression=>{const r=await evaluate(expression);if(r.type==='exception')throw Error(r.exceptionDetails.text);return r.result?.value;};
 await value('Object.defineProperty(navigator,"clipboard",{configurable:true,value:{writeText:async text=>{window.__qaClipboard=text}}}); true');
 const el=await evaluate('document.querySelector("#file")');assert(el.result.sharedId);
 await send('input.setFiles',{context,element:{sharedId:el.result.sharedId},files:[conf]});
 await waitFor(()=>value('document.querySelector("#copyConfig").disabled===false'));
 const encoded=await value('document.querySelector("#configOutput").value');assert.equal(Buffer.from(encoded,'base64').toString(),sample);
 const p=await value('document.querySelector("#password").value');assert.match(p,/^[A-Za-z0-9]{24}$/);
 assert.equal(await value('document.querySelector("#proxyOutput").value'),'socks5://jarvis:'+p+'@127.0.0.1:25344');
 assert.equal(await value('document.querySelector("#proxyOutput").type'),'password');
 await value('document.querySelector("#copyConfig").click()');assert.equal(await value('window.__qaClipboard'),encoded);
 await value('document.querySelector("#copyPassword").click()');assert.equal(await value('window.__qaClipboard'),p);
 await value('document.querySelector("#copyUrl").click()');assert.equal(await value('window.__qaClipboard'),'socks5://jarvis:'+p+'@127.0.0.1:25344');
 await value('document.querySelector("#showUrl").click()');assert.equal(await value('document.querySelector("#proxyOutput").type'),'text');
 await value('document.querySelector("#showUrl").click()');assert.equal(await value('document.querySelector("#proxyOutput").type'),'password');
 const manual='loc@l:password!%&?#';
 await value('document.querySelector("#password").value='+JSON.stringify(manual)+';document.querySelector("#password").dispatchEvent(new Event("input")); true');
 assert.equal(decodeURIComponent(new URL(await value('document.querySelector("#proxyOutput").value')).password),manual);
 await value('document.querySelector("#generate").click()');assert.notEqual(await value('document.querySelector("#password").value'),manual);
 await value('document.querySelector("#pasteConfig").value="vpn://SYNTHETIC";document.querySelector("#importText").click();true');assert(await value('document.querySelector("#copyConfig").disabled'));
 await value('document.querySelector("#pasteConfig").value='+JSON.stringify(sample)+';document.querySelector("#importText").click();true');
 assert.equal(Buffer.from(await value('document.querySelector("#configOutput").value'),'base64').toString(),sample);
 await value('document.querySelector("#clear").click()');
 assert(await value('["configOutput","password","proxyOutput","pasteConfig","file"].every(id=>document.getElementById(id).value==="")'));
 assert(await value('["copyConfig","copyPassword","copyUrl"].every(id=>document.getElementById(id).disabled)'));
 assert.equal(await value('window.__qaClipboard'),' ');
 console.log('PASS Firefox file:// UI: file picker/file input; normalize; auto-password; SOCKS5; masked toggle; clipboard handlers (mocked); manual password; pasted config; reject bad config; clear.');
 await send('session.end');
}
main().catch(e=>{console.error('QA failed:',e.message);process.exitCode=1;}).finally(async()=>{try{ws?.close();}catch{}if(!proc.killed)proc.kill();await Promise.race([once(proc,'exit').catch(()=>{}),delay(1500)]);try{const resolved=path.resolve(tmp),prefix=path.join(path.resolve(os.tmpdir()),"nnmm-amnezia-ui-");if(!resolved.startsWith(prefix))throw Error("unexpected QA temp path");fs.rmSync(resolved,{recursive:true,force:true,maxRetries:2,retryDelay:100});}catch{console.warn('Synthetic QA temp profile could not be removed automatically:',tmp);}});

