// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const source=fs.readFileSync(__dirname+'/import-config.html','utf8').match(/<script>([\s\S]*?)<\/script>/)[1];
const ctx={TextEncoder,btoa,crypto:require('node:crypto').webcrypto};
vm.createContext(ctx);vm.runInContext(source,ctx);
const key=n=>Buffer.alloc(32,n).toString('base64');
const sample='[Interface]\nPrivateKey = '+key(1)+'\nAddress = 192.0.2.2/32\nDNS = 192.0.2.53\nJc = 4\nH1 = 1-3\nI1 = <b 0x00><r 2>\n[Peer]\nPublicKey = '+key(2)+'\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0';
test('removes subscription metadata, accepts CRLF/BOM and preserves AWG parameters',()=>{const out=Buffer.from(ctx.encodeConfig('\ufeff# vpn://SYNTHETIC\r\n'+sample.replace(/\n/g,'\r\n')+'\r\n; comment'),'base64').toString();assert.equal(out,sample+'\n');assert(!out.includes('vpn://'));});
test('accepts standard WireGuard without AWG parameters',()=>{const s=sample.replace(/Jc =.*\nH1 =.*\nI1 =.*\n/,'');assert.equal(Buffer.from(ctx.encodeConfig(s),'base64').toString(),s+'\n');});
test('rejects malformed/unsafe options and wrong sections',()=>{for(const s of ['vpn://synthetic',sample+'\nPostUp = echo test',sample.replace('DNS = 192.0.2.53',''),sample+'\n[Peer]\nPublicKey = '+key(2),sample.replace('Jc = 4','Jc = 4\nJc = 8'),sample.replace('Jc = 4','Jc = $ENV'),sample.replace('Jc = 4','WGConfig = /etc/shadow'),sample.replace('I1 = <b 0x00><r 2>','I1 = vpn://example'),sample.replace(key(1),'SYNTHETIC'),sample.replace('[Interface]','[Other]'),sample.replace('DNS = 192.0.2.53','DNS = \0')])assert.throws(()=>ctx.encodeConfig(s));});
test('rejects excessive source and encoded length',()=>{assert.throws(()=>ctx.encodeConfig(sample+'\n#'+('x'.repeat(65536))));const long=sample.replace('Jc = 4','Jc = '+('a'.repeat(16000))+'\nJmin = '+('a'.repeat(16000))+'\nJmax = '+('a'.repeat(16000)));assert.throws(()=>ctx.encodeConfig(long),/слишком большая/i);});
test('random URL-safe password and percent-encoded manual input',()=>{const p=ctx.createPassword();assert.match(p,/^[A-Za-z0-9]{24}$/);assert.equal(ctx.proxyUrl(p),'socks5://jarvis:'+p+'@127.0.0.1:25344');assert.notEqual(p,ctx.createPassword());const tricky='loc@l:password!%&?#';const u=new URL(ctx.proxyUrl(tricky));assert.equal(decodeURIComponent(u.password),tricky);assert.equal(u.hostname,'127.0.0.1');assert.equal(u.port,'25344');assert.throws(()=>ctx.proxyUrl('short'));assert.throws(()=>ctx.proxyUrl('password with spaces'));});
test('helper has restrictive CSP, no persistent browser storage or outgoing fetch',()=>{const h=fs.readFileSync(__dirname+'/import-config.html','utf8');assert.match(h,/connect-src 'none'/);assert.match(h,/default-src 'none'/);assert(!/\b(?:fetch|XMLHttpRequest|localStorage|sessionStorage|WebSocket)\s*\(/.test(source));});

