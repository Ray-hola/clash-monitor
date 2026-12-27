const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname,'../Sources/ChecksWeb/checks.js'),'utf8');
const functions = source.slice(source.indexOf('function setCoffeeRunning('),source.indexOf("$('resolveNetwork').addEventListener"));
function harness() {
  const elements = new Map();
  function element(id) {
    if(!elements.has(id))elements.set(id,{value:'1',textContent:'',classList:{add(){},remove(){}}});
    return elements.get(id);
  }
  const requests = [];
  const context = vm.createContext({
    $,document:{querySelectorAll:()=>[]},state:{history:{a:[99],b:[123]},lastRun:100},targets:[{id:'a'},{id:'b'}],
    online:true,coffeeRunning:false,coffeeGeneration:0,renderPing(){},updateSummaries(){},updateButtons(){},renderDate(){},
    saved:0,save(){context.saved++;},bridge(op,fields){return new Promise(resolve=>requests.push({op,fields,resolve}));},
    setTimeout,Date,Math,Promise
  });
  function $(id){return element(id);}
  vm.runInContext(functions,context);
  return {context,requests,elements};
}
(async()=>{
  {
    const {context:c,requests:q}=harness();const run=c.runCoffee();
    await Promise.resolve();assert.equal(q.length,2,'quick mode makes one request per target, without warm-up');
    assert.equal(JSON.stringify(c.state.history),JSON.stringify({a:[99],b:[123]}),'start must not erase old results');
    c.online=false;c.coffeeGeneration++;q.forEach(r=>r.resolve({ok:false,paused:true}));await run;
    assert.equal(JSON.stringify(c.state.history),JSON.stringify({a:[99],b:[123]}));assert.equal(c.state.lastRun,100);assert.equal(c.saved,0);
  }
  {
    const {context:c,requests:q}=harness();const run=c.runCoffee();await Promise.resolve();
    q[0].resolve({ok:true,ms:145});await new Promise(resolve=>setImmediate(resolve));
    c.online=false;c.coffeeGeneration++;q[1].resolve({ok:false,paused:true});await run;
    assert.equal(JSON.stringify(c.state.history),JSON.stringify({a:[145],b:[123]}),'pause keeps untested results and completed new samples');
  }
  {
    const {context:c,requests:q,elements}=harness();const run=c.runCoffee();await Promise.resolve();
    q.forEach((r,i)=>r.resolve({ok:true,ms:200+i}));await run;
    assert.equal(JSON.stringify(c.state.history),JSON.stringify({a:[200],b:[201]}));assert.equal(c.coffeeRunning,false);
    assert.match(elements.get('coffeeProgress').textContent,/2 \/ 2/);assert.ok(c.state.lastRun>100);
  }
  {
    const c=vm.createContext({});
    vm.runInContext(source.slice(source.indexOf('function validIP('),source.indexOf('async function runClaude(')),c);
    const noResolver=c.parseDNS('dns-fastly',JSON.stringify({dns_resolver_info:{ip:'not found'},client_ip_info:{ip:'1.1.1.1'}}));
    assert.equal(noResolver.length,0,'never use a client IP as DNS evidence');
    const rows=new Map([['8.8.8.8',{cc:'US'}]]);
    const keys=new Set(['dns-surfshark','dns-v4','dns-v6','dns-v6']);
    const coverage=c.dnsCoverage(rows,keys);
    assert.equal(coverage.tone,'amber');assert.equal(coverage.missing,'Fastly');
    assert.match(coverage.label,/1 个解析器 · 3\/4/);
    keys.add('dns-fastly');
    assert.equal(c.dnsCoverage(rows,keys).tone,'green');
    rows.set('8.8.8.8',{cc:'CN'});assert.equal(c.dnsCoverage(rows,keys).tone,'red');
  }
  console.log('Frontend regression checks: 4 passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
