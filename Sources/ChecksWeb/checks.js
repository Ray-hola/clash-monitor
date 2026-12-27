'use strict';
const $ = id => document.getElementById(id);
const esc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pending = new Map();
let serial = 0, online = false, autoStarted = false, claudeRunning = false, targets = [], coffeeGeneration = 0, coffeeRunning = false;
const cacheKeys = ['cfc-checks-page','cfc-checks-theme','cfc-checks-results'];
const originalStorage = {};
for (const key of cacheKeys) try { originalStorage[key] = localStorage.getItem(key); } catch {}
let cacheReady = false, cacheTimer;
function persistCache() {
  if (!cacheReady) return;
  clearTimeout(cacheTimer);
  cacheTimer = setTimeout(() => {
    const entries = {};
    for (const key of cacheKeys) try { const value=localStorage.getItem(key); if(value!==null)entries[key]=value; } catch {}
    bridge('cache',{entries});
  }, 400);
}
let stored = {};
try { stored = JSON.parse(localStorage.getItem('cfc-checks-results') || '{}'); } catch {}
const state = { traces: stored.traces || {}, dns: stored.dns || [], history: stored.history || {}, lastRun: stored.lastRun || null, environment: [] };
function save() { try { localStorage.setItem('cfc-checks-results', JSON.stringify(state)); } catch {} persistCache(); }
function bridge(op, fields = {}) {
  const id = 'q' + (++serial);
  return new Promise(resolve => {
    const timeout = setTimeout(() => { pending.delete(id); resolve({ok:false,error:'等待检测响应超时'}); }, 25000);
    pending.set(id, result => { clearTimeout(timeout); resolve(result); });
    if (window.webkit?.messageHandlers?.cfc) window.webkit.messageHandlers.cfc.postMessage({id,op,...fields});
    else { clearTimeout(timeout); pending.delete(id); resolve({ok:false,error:'请从本地检测 App 打开此页面'}); }
  });
}
window.cfcReceive = message => {
  if (message.event === 'reply') { const fn = pending.get(message.id); if(fn) {pending.delete(message.id); fn(message);} return; }
  if (message.event !== 'status') return;
  online = message.ready === true;
  $('resolveNetwork').hidden=online;
  $('resolveNetwork').textContent=message.needs_protection?'\u524d\u5f80\u542f\u7528\u7cfb\u7edf\u4fdd\u62a4':'\u67e5\u770b\u4fdd\u62a4\u72b6\u6001';
  $('networkBanner').classList.toggle('online', online);
  $('networkText').textContent = message.reason + (message.port ? ' · 127.0.0.1:' + message.port : '');
  $('footerState').textContent = online ? 'HTTP(S) 仅经现有网关 · 无直连回退' : '网络检测已暂停 · 上次结果保留';
  if (!online && coffeeRunning) { coffeeGeneration++; setCoffeeRunning(false); $('coffeeProgress').textContent = '网络改变，检测暂停；结果保留'; }
  updateButtons();
  if (cacheReady && online && !autoStarted) { autoStarted = true; if (!state.traces.com && !state.traces.ai) runClaude(); }
};
function updateButtons() {
  $('runClaude').disabled = !online || claudeRunning;
  $('runAll').disabled = !online || coffeeRunning;
  document.querySelectorAll('.group-refresh').forEach(b => b.disabled = !online || coffeeRunning);
}
function setPage(page) {
  const coffee = page === 'coffee';
  $('coffeePage').hidden = !coffee; $('claudePage').hidden = coffee;
  document.body.classList.toggle('coffee', coffee);
  $('pageTitle').textContent = coffee ? '网络连通' : 'Claude 检测';
  $('pageDescription').textContent = coffee ? '按地区检测 48 个站点的 HTTPS 可达性和延迟。' : '查看出口、DNS 解析和本地环境特征。';
  document.querySelectorAll('[data-page]').forEach(b => b.classList.toggle('selected', b.dataset.page === page));
  try { localStorage.setItem('cfc-checks-page',page); } catch {}
  persistCache();
  window.scrollTo(0,0);
}
function badge(element, label, tone) { element.textContent = label; element.className = 'badge ' + tone; }
function renderTraces() {
  for (const key of ['com','ai']) {
    const value = state.traces[key];
    if (!value) continue;
    $('ip-'+key).textContent = value.ip || '检测失败';
    $('location-'+key).textContent = (value.error ? (value.ip?'\u672c\u6b21\u672a\u53d6\u5f97\u7ed3\u679c \u00b7 \u4fdd\u7559\u4e0a\u6b21\u51fa\u53e3 \u00b7 ':'')+value.error : '') || [value.loc ? '国家 ' + value.loc : '', value.colo ? '边缘节点 ' + value.colo : '',value.ms != null ? value.ms+' ms' : ''].filter(Boolean).join(' · ');
  }
}
function validIP(value) {
  if(typeof value!=='string')return false;
  if(value.includes(':'))return value.length<=45 && /^[\da-fA-F:.]+$/.test(value);
  const parts=value.split('.');return parts.length===4 && parts.every(p=>/^\d{1,3}$/.test(p)&&Number(p)<=255);
}
function renderDNS() {
  const rows = state.dns.filter(row=>validIP(row.ip));
  $('dnsRows').replaceChildren();
  if(!rows.length) { const empty=document.createElement('div');empty.className='empty';empty.textContent='本次未取得解析器样本，不能判断是否泄露。';$('dnsRows').append(empty);return; }
  const seen = new Set();
  for(const entry of rows) {
    const family = entry.ip.includes(':') ? entry.ip.split(':').filter(Boolean).slice(0,4).join(':') : entry.ip.split('.').slice(0,3).join('.');
    if(seen.has(family))continue; seen.add(family);
    const row=document.createElement('div');row.className='dns-row';
    const ip=document.createElement('div');ip.className='dns-ip';ip.textContent=entry.ip;
    const geo=document.createElement('div');geo.className='dns-geo';geo.textContent=[entry.geo,entry.org,entry.source].filter(Boolean).join(' · ');
    const tag=document.createElement('span');badge(tag,entry.cc?.toUpperCase()==='CN'?'观察到 CN 解析器':(entry.cc || '归属未知'),entry.cc?.toUpperCase()==='CN'?'red':'neutral');
    row.append(ip,geo,tag);$('dnsRows').append(row);
  }
}
function parseDNS(source, text) {
  const value=JSON.parse(text), result=[];
  if(source==='dns-fastly') {const r=value.dns_resolver_info;if(validIP(r?.ip))result.push({ip:r.ip,cc:r.cc,geo:r.cc,org:r.as_name,source:'Fastly'});}
  else for(const [ip,r] of Object.entries(value)) {
    if(!validIP(ip))continue;
    if(source==='dns-surfshark')result.push({ip,cc:r.CountryCode,geo:[r.Country,r.City].filter(Boolean).join(' '),org:r.ISP,source:'Surfshark'});
    else if(Array.isArray(r))result.push({ip,cc:r[0],geo:r[1],org:r[2],source:'BrowserLeaks'});
  }
  return result;
}
const dnsLabels={'dns-fastly':'Fastly','dns-surfshark':'Surfshark','dns-v4':'BrowserLeaks IPv4','dns-v6':'BrowserLeaks IPv6'};
function dnsCoverage(samples, observed) {
  const missing=Object.keys(dnsLabels).filter(key=>!observed.has(key)).map(key=>dnsLabels[key]);
  const domestic=[...samples.values()].some(row=>String(row.cc).toUpperCase()==='CN');
  const label=domestic?'观察到 CN 解析器':samples.size?(samples.size+' 个解析器'):'未取得有效样本';
  return {label:label+' · '+observed.size+'/4 项有样本',
    tone:domestic?'red':missing.length?'amber':'green', missing:missing.join('、')};
}
async function runClaude() {
  if(!online || claudeRunning)return;
  claudeRunning=true;updateButtons();$('runClaude').textContent='检测中…';badge($('dnsBadge'),'检测中','neutral');
  let completed=0;const currentDNS=new Map(),observed=new Set();
  $('dnsBadge').title='';
  const tasks=['com','ai'].map(async key=>{
    const response=await bridge('probe',{key:'claude-'+key});
    if(response.paused)return;
    completed++;
    if(response.ok && response.status===200) {
      const trace=Object.fromEntries(response.text.trim().split('\n').map(line=>{const i=line.indexOf('=');return [line.slice(0,i),line.slice(i+1)];}));
      if(trace.ip && /^[\da-fA-F:.]+$/.test(trace.ip))state.traces[key]={ip:trace.ip,loc:trace.loc,colo:trace.colo,ms:response.ms};
      else state.traces[key]={...(state.traces[key]||{}),error:'返回内容不含有效出口 IP'};
    } else state.traces[key]={...(state.traces[key]||{}),error:response.error || 'HTTP '+response.status};
    renderTraces();
  });
  const sources=[...Array(5).fill('dns-surfshark'),...Array(5).fill('dns-fastly'),...Array(3).fill('dns-v4'),...Array(3).fill('dns-v6')];
  for(const source of sources)tasks.push((async()=>{
    const response=await bridge('probe',{key:source});
    if(response.ok && response.status===200)try {
      for(const row of parseDNS(source,response.text)) {
        observed.add(source);
        if(String(currentDNS.get(row.ip)?.cc).toUpperCase()!=='CN')currentDNS.set(row.ip,row);
      }
    } catch {}
  })());
  await Promise.allSettled(tasks);
  if(currentDNS.size)state.dns=[...currentDNS.values()];
  renderDNS();
  const coverage=dnsCoverage(currentDNS,observed);
  badge($('dnsBadge'),coverage.label,coverage.tone);
  $('dnsBadge').title=coverage.missing?'未取得样本的项目 · '+coverage.missing:'';
  if(!currentDNS.size && state.dns.length)badge($('dnsBadge'),'本次未取得样本 · 保留上次结果','amber');
  if(completed||currentDNS.size){state.lastRun=Date.now();save();renderDate();}claudeRunning=false;$('runClaude').textContent='重新检测';updateButtons();
}
function renderDate(){if(state.lastRun)$('lastRun').textContent='上次检测 '+new Date(state.lastRun).toLocaleTimeString();}
function detectEnvironment(){
  const timezone=Intl.DateTimeFormat().resolvedOptions().timeZone || '未知';
  const locale=Intl.DateTimeFormat().resolvedOptions().locale || '未知';
  const languages=[...(navigator.languages||[navigator.language])];
  const lower=languages.map(s=>s.toLowerCase());
  const sc=/^(zh-cn|zh-hans|zh$)/, tc=/^(zh-tw|zh-hk|zh-mo|zh-hant)/;
  const cnZones=['Asia/Shanghai','Asia/Urumqi','Asia/Chongqing','Asia/Chungking','Asia/Harbin','Asia/Kashgar'];
  const fontsSC=['Microsoft YaHei','SimSun','SimHei','KaiTi','FangSong','DengXian','PingFang SC','Hiragino Sans GB','STHeiti','STSong','Songti SC','Source Han Sans CN','Noto Sans CJK SC','WenQuanYi Micro Hei'];
  const fontsTC=['Microsoft JhengHei','PMingLiU','MingLiU','PingFang TC','PingFang HK','Noto Sans CJK TC'];
  const ctx=document.createElement('canvas').getContext('2d'),text='mmmmmmmmmmlliWW汉字测试';
  const available=font=>['monospace','sans-serif','serif'].some(base=>{ctx.font='72px '+base;const before=ctx.measureText(text).width;ctx.font='72px "'+font+'",'+base;return Math.abs(ctx.measureText(text).width-before)>.5;});
  const scFonts=fontsSC.filter(available),tcFonts=fontsTC.filter(available),offset=new Date().getTimezoneOffset();
  const ua=navigator.userAgent;const family=/Mac|iPhone|iPad/.test(ua)?'Apple / WebKit':/Windows/.test(ua)?'Windows':/Android/.test(ua)?'Android':'其他平台';
  const signals=[
    {title:'系统时区',weight:30,value:timezone,ratio:cnZones.includes(timezone)?1:['Asia/Hong_Kong','Asia/Macau','Asia/Taipei'].includes(timezone)?.6:0},
    {title:'浏览器语言',weight:24,value:languages.join(', '),ratio:sc.test(lower[0]||'')?1:tc.test(lower[0]||'')?.5:lower.some(x=>sc.test(x))?.7:lower.some(x=>x.startsWith('zh'))?.4:0},
    {title:'已安装中文字体',weight:20,value:[...scFonts,...tcFonts].join(' · ') || '未探测到列表中的中文字体',ratio:scFonts.length?Math.min(1,.75+.08*scFonts.length):tcFonts.length?.5:0},
    {title:'Intl 区域设置',weight:10,value:locale,ratio:sc.test(locale.toLowerCase())?1:locale.toLowerCase().startsWith('zh')?.5:0},
    {title:'时区偏移',weight:8,value:'UTC'+(offset<=0?'+':'−')+Math.abs(offset/60)+' · getTimezoneOffset = '+offset,ratio:offset===-480?.7:0},
    {title:'Emoji 渲染家族',weight:8,value:family+' · 仅记录 UA 家族，不做国旗屏蔽判断',ratio:0}
  ];
  state.environment=signals.map(s=>({...s,points:Math.round(s.weight*s.ratio)}));
  const total=state.environment.reduce((n,s)=>n+s.points,0);
  $('scoreNumber').textContent=total;$('scoreArc').style.strokeDashoffset=String(314.16*(1-total/100));
  badge($('scoreBand'),total<=30?'较少区域特征':total<=60?'中等区域特征':'较多区域特征',total<=30?'green':total<=60?'amber':'red');
  $('signalRows').innerHTML=state.environment.map((s,i)=>'<div class="signal-row"><span class="signal-index">'+(i+1)+'</span><div><span class="signal-name">'+esc(s.title)+'</span><span class="signal-weight">权重 '+s.weight+'</span><div class="signal-detail">'+esc(s.value)+'</div></div><div class="signal-points">+'+s.points+'<div class="signal-bar"><i style="width:'+Math.round(s.ratio*100)+'%"></i></div></div></div>').join('');
  $('webrtcText').textContent=(typeof RTCPeerConnection==='function'?'当前 WebKit 支持 WebRTC，但本页不发起 STUN 请求。':'当前 WebKit 未提供 RTCPeerConnection。')+'受保护应用的直连 UDP 由进程防火墙限制；这不是浏览器 WebRTC 出口实测，不能据此断言没有泄露。';
}
const groups=[{id:'cn',name:'中国'},{id:'jp',name:'日本'},{id:'us',name:'美国'},{id:'gl',name:'全球'}];
function median(values){const sorted=values.filter(x=>typeof x==='number'&&x>=0).sort((a,b)=>a-b);return sorted.length?sorted[Math.floor(sorted.length/2)]:null;}
function tone(ms){return ms<0?'failed':ms<100?'good':ms<400?'medium':'slow';}
function renderCountries(){
  $('countryGroups').innerHTML=groups.map(group=>'<section class="country-block"><div class="country-head"><h2>'+group.name+'</h2><span class="country-summary" id="summary-'+group.id+'">准备测试</span><button class="group-refresh" data-group="'+group.id+'">重新检测</button></div><div class="ping-grid">'+targets.filter(t=>t.group===group.id).map(t=>'<div class="ping-item" id="'+t.id+'"><div class="ping-content"><div class="ping-name">'+esc(t.name)+'</div><div class="ping-dots"></div></div><div class="ping-ms">—</div></div>').join('')+'</div></section>').join('');
  document.querySelectorAll('.group-refresh').forEach(b=>b.addEventListener('click',()=>runCoffee(b.dataset.group)));
  for(const target of targets)renderPing(target.id);
  updateSummaries();updateButtons();
}
function renderPing(id){
  const element=$(id);if(!element)return;
  const values=state.history[id]||[],ms=median(values),rounds=Math.max(Number($('rounds').value),values.length);
  element.querySelector('.ping-dots').innerHTML=Array.from({length:rounds},(_,i)=>'<i class="ping-dot '+(i<values.length?tone(values[i]):'')+'"></i>').join('');
  const display=element.querySelector('.ping-ms');
  display.textContent=ms===null?(values.length?'超时':'—'):ms+' ms';
  display.style.color=ms===null?'var(--muted)':ms<100?'var(--green)':ms<400?'var(--medium)':'var(--amber)';
  element.title=values.length?'成功 '+values.filter(v=>v>=0).length+' / '+values.length+'；HTTPS 可达性，不等于业务可用':'等待检测';
}
function updateSummaries(){for(const group of groups){const items=targets.filter(t=>t.group===group.id);const values=items.map(t=>median(state.history[t.id]||[])).filter(v=>v!==null);const element=$('summary-'+group.id);if(element)element.textContent=values.length+'/'+items.length+' 可达'+(values.length?' · 平均 '+Math.round(values.reduce((a,b)=>a+b,0)/values.length)+' ms':'');}}
function setCoffeeRunning(value){coffeeRunning=value;if(!value)document.querySelectorAll('.ping-item.running').forEach(el=>el.classList.remove('running'));$('cancelCoffee').hidden=!value;$('rounds').disabled=value;updateButtons();}
async function runCoffee(group=null){
  if(!online||coffeeRunning)return;
  const items=targets.filter(t=>!group||t.group===group),rounds=Number($('rounds').value),generation=++coffeeGeneration;
  const samples=Object.fromEntries(items.map(t=>[t.id,[]]));
  setCoffeeRunning(true);let next=0,done=0,paused=false;
  $('coffeeProgress').textContent='正在检测，上次结果保留至新结果返回…';
  async function worker(){
    while(next<items.length&&generation===coffeeGeneration&&online){
      const target=items[next++],tile=$(target.id);tile?.classList.add('running');
      if(rounds>1)await bridge('probe',{key:target.id});
      for(let i=0;i<rounds&&generation===coffeeGeneration&&online;i++){
        const result=await bridge('probe',{key:target.id});
        if(generation!==coffeeGeneration||!online)return;
        if(result.paused){paused=true;return;}
        samples[target.id].push(result.ok?result.ms:-1);
        state.history[target.id]=[...samples[target.id]];done++;
        renderPing(target.id);updateSummaries();
        $('coffeeProgress').textContent='已完成 '+done+' / '+(items.length*rounds)+' 次测量';save();
        if(i+1<rounds)await new Promise(r=>setTimeout(r,90+Math.random()*140));
      }
      tile?.classList.remove('running');
    }
  }
  await Promise.allSettled(Array.from({length:Math.min(9,items.length)},worker));
  if(generation===coffeeGeneration){
    setCoffeeRunning(false);
    $('coffeeProgress').textContent=(paused?'\u68c0\u6d4b\u6682\u505c \u00b7 \u5df2\u6709\u7ed3\u679c\u4fdd\u7559 \u00b7 ':'\u68c0\u6d4b\u5b8c\u6210 \u00b7 ')+done+' / '+(items.length*rounds)+' \u6b21\u6d4b\u91cf';
    if(done){state.lastRun=Date.now();save();renderDate();}
  }
}
$('resolveNetwork').addEventListener('click',()=>window.webkit?.messageHandlers?.cfc?.postMessage({op:'showProtection'}));
$('runClaude').addEventListener('click',runClaude);$('runAll').addEventListener('click',()=>runCoffee());
$('cancelCoffee').addEventListener('click',()=>{coffeeGeneration++;bridge('cancel');setCoffeeRunning(false);$('coffeeProgress').textContent='检测已停止，结果保留';});
$('copyReport').addEventListener('click',()=>{window.webkit?.messageHandlers?.cfc?.postMessage({op:'copy',text:JSON.stringify({networkReady:online,...state},null,2)});$('copyReport').textContent='已复制';setTimeout(()=>$('copyReport').textContent='复制报告',1500);});
window.cfcSelectPage = page => {
  if(page!=='claude'&&page!=='coffee')return;
  window.cfcNativePage=page;setPage(page);
};
try{setPage(window.cfcNativePage||localStorage.getItem('cfc-checks-page')||'claude');}catch{}

renderTraces();if(state.dns.length){renderDNS();badge($('dnsBadge'),'上次检测样本','neutral');}renderDate();detectEnvironment();updateButtons();
bridge('init').then(result=>{
  if(result.ok!==true){$('footerState').textContent='检测组件未就绪，已保存结果保留';return;}
  for(const key of cacheKeys) if(originalStorage[key]==null && typeof result.cache?.[key]==='string') {
    try { localStorage.setItem(key,result.cache[key]); } catch {}
  }
  try {
    const saved=JSON.parse(localStorage.getItem('cfc-checks-results')||'{}');
    state.traces=saved.traces||state.traces;state.dns=saved.dns||state.dns;
    state.history=saved.history||state.history;state.lastRun=saved.lastRun||state.lastRun;

    setPage(window.cfcNativePage||localStorage.getItem('cfc-checks-page')||'claude');
  } catch {}
  cacheReady=true;targets=result.targets||[];
  renderTraces();renderDNS();if(state.dns.some(row=>validIP(row.ip)))badge($('dnsBadge'),'\u4e0a\u6b21\u68c0\u6d4b\u6837\u672c','neutral');renderDate();renderCountries();persistCache();
  if(online && !autoStarted){autoStarted=true;if(!state.traces.com&&!state.traces.ai)runClaude();}
});
