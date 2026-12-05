const assert = require('node:assert/strict');
const {parse, selectEndpoint} = require('../src/testssl-import.js');
const f = require('./fixtures/round3-reference.json');
const h = f.headerlens;
const query = {host:h.host, ip:h.ip_address, port:h.port};
const imported = parse(JSON.stringify(f.baseline));
const matched = selectEndpoint(imported, query);
assert.equal(matched.ip, '104.16.133.229');
assert.equal(selectEndpoint({...imported,targets:[...imported.targets].reverse()},query).ip,matched.ip);
assert.throws(()=>selectEndpoint(imported,{...query,ip:f.http_peer}),/found 0/);
assert.throws(()=>selectEndpoint(imported,{...query,port:8443}),/found 0/);
assert.throws(()=>selectEndpoint({targets:[matched,matched]},query),/found 2/);
const baseline = f.baseline.scanResult.find(t=>t.ip===h.ip_address && t.targetHost===h.host && +t.port===h.port);
const mapping={'TLS 1.0':'tls1','TLS 1.1':'tls1_1','TLS 1.2':'tls1_2','TLS 1.3':'tls1_3'};
let pairs=0;const unique=new Set();
for (const [protocol,suffix] of Object.entries(mapping)) {
 const actual=h.accepted_ciphers.filter(c=>c.protocols.includes(protocol)).map(c=>parseInt(c.id_hex,16)).sort((a,b)=>a-b);
 const prefix=`cipher-${suffix}_x`;
 const expected=baseline.serverPreferences.filter(c=>c.id.startsWith(prefix)).map(c=>parseInt(c.id.slice(prefix.length),16)).sort((a,b)=>a-b);
 assert.deepEqual(actual,expected,protocol);pairs+=actual.length;actual.forEach(c=>unique.add(c));
}
assert.equal(pairs,32);assert.equal(unique.size,24);
assert.equal(h.protocols.length,6);
assert.equal(h.certificates.length,2);assert.equal(h.cert_chains.length,2);
assert.deepEqual([h.rating.protocol_score,h.rating.key_exchange_score,h.rating.cipher_strength_score],[95,90,90]);
assert.deepEqual([h.rating.protocol_weighted,h.rating.key_exchange_weighted,h.rating.cipher_strength_weighted],[28,27,36]);
assert.equal(h.rating.final_score,91);assert.equal(h.grade,'B');
assert(h.server_defaults.some(x=>x.value.includes('Brotli')));
console.log('Round 3 report comparison: endpoint matching, suites, certificates, rating and Brotli preserved (replay, not detector proof)');

const normalizedHash = value => value.replaceAll(':','').toUpperCase();
const expectedFingerprints = baseline.serverDefaults.filter(x=>x.id.startsWith('cert_fingerprintSHA256 ')).map(x=>normalizedHash(x.finding)).sort();
assert.deepEqual(h.certificates.map(c=>normalizedHash(c.sha256_fingerprint)).sort(),expectedFingerprints);
for (const [i,cert] of h.certificates.entries()) assert.equal(normalizedHash(h.cert_chains[i][0].sha256_fingerprint),normalizedHash(cert.sha256_fingerprint));
const referenceSigs=baseline.fs.find(x=>x.id==='FS_TLS12_sig_algs').finding.split(/\s+/).sort();
assert.deepEqual(h.fs_details.find(x=>x.label==='TLS 1.2 Signature Algorithms').value.split(', ').sort(),referenceSigs);
assert(h.certificates.every(c=>!c.is_expired && c.expiring_soon));
console.log('Reference certificate fingerprints/chains, TLS 1.2 signatures and distinct valid/expiry warnings preserved');
