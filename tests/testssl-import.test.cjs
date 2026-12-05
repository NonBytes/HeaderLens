const assert = require('node:assert/strict');
const fs = require('node:fs'), vm = require('node:vm'), path = require('node:path');
const parser = require('../src/testssl-import.js');
const flat = [{id:'TLS1_2',ip:'example.com/192.0.2.1',port:'443',severity:'OK',finding:'offered'},
 {id:'heartbleed',ip:'example.com/192.0.2.1',port:'443',severity:'HIGH',finding:'VULNERABLE',cve:'CVE-2014-0160',cwe:'CWE-119',hint:'Upgrade'},
 {id:'TLS1_3',ip:'other.test/192.0.2.2',port:'8443',severity:'INFO',finding:'not tested'}];
let report = parser.parse(JSON.stringify(flat));
assert.equal(report.targets.length,2);assert.equal(report.targets[0].target,'example.com:443');assert.equal(report.targets[0].findings[1].cve,'CVE-2014-0160');
const pretty={version:'3.2',scanResult:[{targetHost:'example.com',ip:'192.0.2.1',port:'443',protocols:[{id:'TLS1_3',severity:'OK',finding:'offered'}],vulnerabilities:[{id:'heartbleed',severity:'OK',finding:'not vulnerable'}]}]};
report=parser.parse(JSON.stringify(pretty));assert.equal(report.targets[0].version,'3.2');assert.equal(report.targets[0].findings[0].category,'protocols');
assert.equal(parser.parse(JSON.stringify(report)).targets[0].target,'example.com:443');
const csv='"id","fqdn/ip","port","severity","finding","cve","cwe"\r\n"TLS1_2","example.com/192.0.2.1","443","OK","offered, with ""quotes""\nand newline","",""';
report=parser.parse(csv);assert.equal(report.targets[0].findings[0].finding,'offered, with "quotes"\nand newline');
assert.throws(()=>parser.parse('"id","severity","finding"\n"x","OK","unterminated'),/unclosed/);
assert.throws(()=>parser.parse('{broken'),/Invalid/);assert.throws(()=>parser.parse('{"hello":1}'),/No testssl/);
const log='testssl.sh 3.2\n Start 2026-12-02 -->> 192.0.2.1:443 (example.com) <<--\n Testing protocols\n TLS1.2  \x1b[0;32moffered\x1b[0m\n Heartbleed \x1b[1;31mVULNERABLE\x1b[0m\n Start 2026-12-02 -->> 192.0.2.2:8443 (other.test) <<--\n TLS1.3  offered';
report=parser.parse(log);assert.equal(report.targets.length,2);assert(report.targets[0].findings.some(f=>f.severity==='CRITICAL'));assert(report.targets[0].findings.some(f=>f.severity==='OK'));
assert(!report.targets.flatMap(t=>t.findings).some(f=>f.finding.includes('\x1b')));
const html='<!DOCTYPE html><html><head><script>throw Error("execute")</script><style>body{}</style></head><body><pre>testssl.sh\n Start --&gt;&gt; 192.0.2.1:443 (example.com) &lt;&lt;--\n heartbleed <span style="color:#e52207;font-weight:bold;">VULNERABLE</span>\n &lt;img src=x onerror=alert(1)&gt;</pre></body></html>';
report=parser.parse(html);assert.equal(report.format,'html');assert.equal(report.targets.length,1);assert(report.targets[0].findings.some(f=>f.severity==='CRITICAL'));assert(!JSON.stringify(report).includes('throw Error'));
const nestedHtml='<!DOCTYPE html><html><head><scr<script>ipt>alert(1)</script\t\n bar><style>body{color:red}</style\n x></head><body><pre>testssl.sh\n TLS1.2 <span style="color:#008817;">offered</span>\n heartbleed <span style="color:#e52207;font-weight:bold;">VULNERABLE</span></pre></body></html>';
const nestedReport=parser.parse(nestedHtml);assert.equal(nestedReport.format,'html');assert(!JSON.stringify(nestedReport).includes('alert(1)'));assert(!JSON.stringify(nestedReport).includes('color:red'));assert(nestedReport.targets[0].findings.some(f=>f.severity==='OK'));assert(nestedReport.targets[0].findings.some(f=>f.severity==='CRITICAL'));
const source=fs.readFileSync(path.join(__dirname,'../src/app.js'),'utf8');
const ctx={esc:value=>String(value||'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('"','&quot;'),ICONS:{},tlsStatusChipClass:s=>s==='secure'?'is-good':s==='insecure'?'is-danger':'',renderSection:(_c,_i,title,rows)=>`<h2>${title}</h2>`+rows.join('')};
vm.createContext(ctx);vm.runInContext(source.slice(source.indexOf('function renderTlsExplanation('),source.indexOf('function openHeaderModal(')),ctx);vm.runInContext(source.slice(source.indexOf('function importedTestsslStatus('),source.indexOf('// --- History ---')),ctx);
// Imported findings now render through the same chip helper as the TLS tab.
vm.runInContext(source.slice(source.indexOf('function tlsStatusChipClass('),source.indexOf('const TLS_VULN_STATUSES')),ctx);
const rendered=ctx.renderImportedTestssl(report);assert(!rendered.includes('<img'));assert(rendered.includes('&lt;img'));assert(rendered.includes('CRITICAL'));assert(ctx.importedTestsslMarkdown(report).includes('&lt;img'));
const text=parser.parse('testssl.sh\n TLS1.3  offered');assert(text.targets[0].findings.every(f=>f.severity==='INFO'));
assert(parser.looksLike(log));assert(parser.looksLike(csv));assert(!parser.looksLike('HTTP/1.1 200 OK\r\nServer: nginx'));
console.log('testssl import: flat/pretty JSON, CSV quoting, ANSI LOG/TXT, safe HTML, multiple targets, source severity and exports passed');
const historyList={innerHTML:'',querySelectorAll:()=>[]};
Object.assign(ctx,{document:{getElementById:id=>id==='history-list'?historyList:{value:''}},calculateScore:()=>80,scoreToChipClass:()=>'',scoreGrade:()=> 'A',formatDate:String,buildResultOverviewChips:()=>'',emptyState:()=>''});
vm.runInContext(source.slice(source.indexOf('function isTlsHistory('),source.indexOf('window.deleteHistoryEntry')),ctx);
const entry={id:'imported',url:report.targets[0].target,timestamp:'today',result:report.targets[0]};
ctx.renderHistoryList([entry]);assert(ctx.isTlsHistory(entry));assert.equal(ctx.historyScore(entry),null);assert(!historyList.innerHTML.includes('Score null'));assert(!historyList.innerHTML.includes('Avg Score'));assert(historyList.innerHTML.includes('Imported report'));assert(historyList.innerHTML.includes('testssl.sh import'));assert(ctx.renderHistoryResult(entry).includes('Imported observations'));
console.log('Imported TLS history displays without fabricated native scores');
const nodes={}, listeners={}, saved=[];
const app={...ctx,TestsslImport:parser,fileResult:null,console,
 document:{getElementById:id=>nodes[id] ||= {value:'',addEventListener:(_event,fn)=>listeners[id]=fn}},
 showLoading(){},showResults(_tab,html){app.output=html;},showError(_tab,error){app.error=error;},
 renderSingleResult:()=> 'HTTP results',
 invoke:async(command,args)=>{if(command==='save_to_history'){saved.push(args);return;}if(command==='scan_file')return{url:'(file)',final_url:'(file)'};throw Error('Unexpected command');}};
vm.createContext(app);
vm.runInContext(source.slice(source.indexOf("document.getElementById('file-scan-btn').addEventListener"),source.indexOf('// --- File drag & drop')),app);
(async()=>{
 nodes['file-content']={value:JSON.stringify(flat)};nodes['file-format']={value:'auto'};nodes['file-label']={value:'Example report'};
 await listeners['file-scan-btn']();assert.equal(app.fileResult.source,'testssl.sh');assert.equal(saved.length,2);assert.equal(saved[0].result.target,'example.com:443');
 nodes['file-content'].value='{broken';await listeners['file-scan-btn']();assert.equal(app.fileResult,null);assert(app.error.includes('Invalid'));
 nodes['file-content'].value='TLS1.3 offered';nodes['file-format'].value='testssl';await listeners['file-scan-btn']();assert.equal(app.fileResult.targets[0].findings[0].severity,'INFO');
 nodes['file-content'].value='HTTP/1.1 200 OK\nServer: nginx';nodes['file-format'].value='auto';await listeners['file-scan-btn']();assert.equal(app.output,'HTTP results');assert.equal(saved.at(-1).result.url,'Example report');
 console.log('File Import routes reports, saves each target, handles invalid JSON and preserves HTTP imports');
})().catch(error=>{console.error(error);process.exitCode=1;});
const consoleFindings = [
 {id:'line_33',category:'Testing cipher categories',severity:'INFO',finding:'Testing cipher categories'},
 {id:'line_35',category:'Testing cipher categories',severity:'OK',finding:'NULL ciphers (no encryption)             not offered (OK)'},
 {id:'line_40',category:'Testing cipher categories',severity:'LOW',finding:'Obsoleted CBC ciphers (AES, ARIA etc.)     offered'},
];
const presentation = ctx.importedTestsslPresentation(consoleFindings[1]);
assert.equal(presentation.label,'NULL ciphers (no encryption)');assert.equal(presentation.value,'not offered (OK)');
const tidy=ctx.renderImportedTestssl({source:'testssl.sh',format:'text',target:'example.com:443',ip:'',version:'',findings:consoleFindings});
assert(tidy.includes('cipher categories (2)'));assert(tidy.includes('>NULL ciphers (no encryption)</span>'));assert(!tidy.includes('>line_35</span>'));assert(tidy.includes('is-weak-alg'));assert(tidy.includes('Source record: line_35'));
assert.equal(ctx.importedTestsslPresentation({id:'cipherlist_CBC',finding:'offered'}).label,'Block Cipher Mode (CBC)');
assert(ctx.importedTestsslMarkdown({targets:[{target:'example',format:'text',findings:consoleFindings}]}).includes('line\\_35'));
console.log('Imported output uses readable names, separate values, native status styling and no duplicate section headings');
