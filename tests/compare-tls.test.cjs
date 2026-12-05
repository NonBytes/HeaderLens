const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../src/app.js'),'utf8');
const html=fs.readFileSync(path.join(__dirname,'../src/index.html'),'utf8');
const listeners={}, nodes={},calls=[],saved=[],downloads=[];
const getNode=id=>nodes[id] ||= {innerHTML:'',classList:{add(){},remove(){}},addEventListener:(_event,fn)=>listeners[id]=fn};
const ctx={document:{getElementById:getNode},console,esc:String,requestAnimationFrame:fn=>fn(),alignComparePanels(){},
 renderBatchTls:tls=>tls.error?`Error: ${tls.error}`:`TLS ${tls.score}`,saveTlsHistory:async tls=>{if(!tls.error)saved.push(tls);},
 makeBatchFallbackError:(url,error)=>({url,error:String(error)}),downloadText:(text,name)=>downloads.push({text,name}),
 invoke:async(command,args)=>{calls.push({command,args});if(command==='scan_tls'){if(args.target.includes('tls-fail'))throw Error('TLS failed');return{target:args.target,score:95,grade:'A'};}if(command==='scan_url'){if(args.url.includes('http-fail'))throw Error('HTTP failed');return{url:args.url,final_url:args.url};}return command==='export_tls_report'?'TLS Markdown':'HTTP Markdown';}};
vm.createContext(ctx);
vm.runInContext(source.slice(source.indexOf('async function saveCompareHttpHistory('),source.indexOf('function buildCompareProtoTabsHTML(')),ctx);
vm.runInContext(source.slice(source.indexOf('function extractCompareTlsMetrics('),source.indexOf('function renderCompareState(')),ctx);
vm.runInContext(source.slice(source.indexOf("document.getElementById('export-compare-json-btn')"),source.indexOf('// Enter key triggers')),ctx);
// Comparison cells render through the same chip helper as the TLS tab.
vm.runInContext(source.slice(source.indexOf('function tlsStatusChipClass('),source.indexOf('const TLS_VULN_STATUSES')),ctx);
(async()=>{
 const a=await ctx.scanCompareUrlSide('http://example.com:80/path',true,['X-Test: yes'],true);
 assert(calls.some(c=>c.command==='save_to_history'&&c.args.url==='http://example.com:80/path'));
 const b=await ctx.scanCompareUrlSide('http-fail.test',false,[],true);
 assert.equal(a.tls.target,'https://example.com/path');assert(a.result&&!a.isDual);
 assert(b.http.result.error&&b.https.result.error&&b.tls.score===95);assert.equal(saved.length,2);
 assert(calls.some(c=>c.command==='scan_url'&&c.args.customHeaders[0]==='X-Test: yes'));
 const failed=await ctx.scanCompareUrlSide('https://tls-fail.test',false,[],true);
 assert(failed.tls.error&&!failed.result.error);
 calls.length=0;await ctx.scanCompareUrlSide('no-tls.test',false,[]);assert(!calls.some(c=>c.command==='scan_tls'));
 assert.equal(calls.filter(c=>c.command==='save_to_history').length,2);
 assert(calls.some(c=>c.command==='save_to_history'&&c.args.url==='http://no-tls.test'));
 assert(calls.some(c=>c.command==='save_to_history'&&c.args.url==='https://no-tls.test'));
 calls.length=0;await ctx.saveCompareHttpHistory({isDual:false,label:'file: imported headers',result:{url:'(file)'}});
 assert.equal(calls[0].args.url,'file: imported headers');
 calls.length=0;await ctx.saveCompareHttpHistory({isDual:false,label:'failed',result:{error:'HTTP failed'}});
 assert.equal(calls.length,0);
 ctx.renderCompareTlsState(a,failed);
 assert(getNode('compare-panel-a').innerHTML.includes('TLS 95'));assert(getNode('compare-panel-b').innerHTML.includes('TLS failed'));
 const pqcSideA={isDual:false,label:'pqc-a.test',tls:{target:'pqc-a.test',score:98,grade:'A+',negotiated_protocol:'TLS 1.3',negotiated_cipher:'TLS_AES_256_GCM_SHA384',negotiated_kx_group:'X25519MLKEM768',fs_details:[{label:'PQC Readiness Assessment',value:'Ready (Hybrid ML-KEM-768)',status:'secure'}]}};
 const pqcSideB={isDual:false,label:'classical-b.test',tls:{target:'classical-b.test',score:85,grade:'A',negotiated_protocol:'TLS 1.3',negotiated_cipher:'TLS_AES_256_GCM_SHA384',negotiated_kx_group:'X25519',fs_details:[{label:'PQC Readiness Assessment',value:'Classical Only',status:'warning'}]}};
 ctx.renderCompareTlsState(pqcSideA,pqcSideB);
 const diffHtml=getNode('compare-summary').innerHTML;
 for(const expected of ['TLS &amp; PQC Comparison','Score / Grade','Protocol','Cipher','Key Exchange (PQC)','PQC Readiness','98/100 · A+','85/100 · A','X25519MLKEM768','X25519','Ready (Hybrid ML-KEM-768)','Classical Only','Match','Diff']){
  assert(diffHtml.includes(expected),`Missing expected compare diff text: ${expected}`);
 }
 ctx.state={sideA:a,sideB:failed};vm.runInContext('currentCompareState=state',ctx);
 await listeners['export-compare-json-btn']();assert.equal(JSON.parse(downloads.at(-1).text).sideA.tls.score,95);
 await listeners['export-compare-md-btn']();assert(downloads.at(-1).text.includes('TLS Markdown'));assert(downloads.at(-1).text.includes('TLS failed'));
 const toolbar=html.slice(html.indexOf('<div class="compare-toolbar">'),html.indexOf('<div id="compare-mode-url"'));
 for(const id of ['compare-btn','compare-file-btn','compare-hist-btn','compare-hvh-btn']){assert(toolbar.includes(`id="${id}"`));assert.equal(html.split(`id="${id}"`).length-1,1);}
 console.log('Compare TLS: single/dual scans, failures, history, TLS panels, exports and toolbar actions passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
