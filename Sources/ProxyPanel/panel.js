const host = 'local.clashforclaude.proxy_panel';
const statusLine = document.getElementById('status');
const groupList = document.getElementById('groups');
const search = document.getElementById('search');
const refresh = document.getElementById('refresh');
const protection = document.getElementById('protection');
const proxyGroups = document.getElementById('proxy-groups');
const showProtection = document.getElementById('show-protection');
const showGroups = document.getElementById('show-groups');
const protectionStatus = document.getElementById('protection-status');
const protectionRefresh = document.getElementById('refresh-protection');
const block = document.getElementById('block');
const resume = document.getElementById('resume');
const expandedGroups = new Set();
let groups = [];
let busy = false;
let protectionBusy = false;

async function request(message) {
  const response = await chrome.runtime.sendNativeMessage(host, message);
  if (!response?.ok) throw new Error(response?.error || '无法读取代理状态。');
  return response;
}

function renderGroups() {
  const query = search.value.trim().toLowerCase();
  groupList.replaceChildren();
  for (const group of groups) {
    const matchesGroup = group.name.toLowerCase().includes(query);
    const members = matchesGroup ? group.nodes : group.nodes.filter((node) => node.name.toLowerCase().includes(query));
    if (!matchesGroup && members.length === 0) continue;
    const details = document.createElement('details');
    details.open = Boolean(query) || expandedGroups.has(group.name);
    details.addEventListener('toggle', () => {
      if (search.value.trim() || !details.isConnected) return;
      if (details.open) expandedGroups.add(group.name);
      else expandedGroups.delete(group.name);
    });
    const summary = document.createElement('summary');
    summary.textContent = group.name;
    const current = document.createElement('span');
    current.textContent = [group.type, group.current].filter(Boolean).join(' · ');
    summary.append(current);
    const nodes = document.createElement('div');
    nodes.className = 'nodes';
    for (const node of members) {
      const button = document.createElement('button');
      button.className = 'node';
      button.disabled = busy || !group.selectable || node.name === group.current;
      button.classList.toggle('active', node.name === group.current);
      const name = document.createElement('span');
      name.textContent = node.name;
      const delay = document.createElement('small');
      delay.textContent = Number.isFinite(node.delay) && node.delay > 0 ? `${node.delay} ms` : node.type;
      button.append(name, delay);
      button.addEventListener('click', () => send({ action: 'select', group: group.name, node: node.name }));
      nodes.append(button);
    }
    details.append(summary, nodes);
    groupList.append(details);
  }
  if (query && !groupList.childElementCount) {
    const empty = document.createElement('p');
    empty.textContent = '没有匹配的代理组或节点。';
    groupList.append(empty);
  }
}

async function send(message) {
  if (busy) return;
  busy = true;
  refresh.disabled = true;
  statusLine.classList.remove('error');
  statusLine.textContent = message.action === 'select' ? '正在切换节点…' : '正在读取 Clash 代理组…';
  renderGroups();
  try {
    const response = await request(message);
    const firstLoad = groups.length === 0;
    groups = response.groups;
    if (firstLoad && groups.length) expandedGroups.add(groups.find((group) => group.selectable)?.name ?? groups[0].name);
    statusLine.textContent = groups.length ? `${groups.length} 个代理组` : 'Clash 当前没有代理组。';
    if (message.action === 'select') statusLine.textContent = `已切换到 ${message.node}`;
  } catch (error) {
    statusLine.classList.add('error');
    statusLine.textContent = error.message;
  } finally {
    busy = false;
    refresh.disabled = false;
    renderGroups();
  }
}

async function updateProtection(action) {
  if (protectionBusy) return;
  protectionBusy = true;
  protectionRefresh.disabled = block.disabled = resume.disabled = true;
  protectionStatus.classList.remove('error');
  try {
    const state = await request({ action });
    document.getElementById('state').textContent = state.ready ? '已放行' : '已阻断';
    document.getElementById('scope-label').textContent = state.managed ? '单端口隔离 · GLOBAL' : 'TUN';
    protectionStatus.textContent = state.reason;
    document.getElementById('tun').textContent = state.tun ? state.tun_reason : `未就绪 · ${state.tun_reason}`;
    document.getElementById('vpn').textContent = state.vpn ? state.vpn_reason : `未就绪 · ${state.vpn_reason}`;
    const log = document.getElementById('log');
    const contents = state.log.length ? state.log.join('\n') : '暂无网关日志。';
    if (log.textContent !== contents) {
      const following = log.scrollHeight - log.clientHeight - log.scrollTop < 12;
      log.textContent = contents;
      if (following) log.scrollTop = log.scrollHeight;
    }
    block.disabled = state.manual;
    resume.disabled = !state.firewall;
  } catch (error) {
    document.getElementById('state').textContent = '网关状态未知';
    protectionStatus.classList.add('error');
    protectionStatus.textContent = error.message;
  } finally {
    protectionBusy = false;
    protectionRefresh.disabled = false;
  }
}

function selectTab(showingProtection) {
  protection.hidden = !showingProtection;
  proxyGroups.hidden = showingProtection;
  showProtection.setAttribute('aria-pressed', String(showingProtection));
  showGroups.setAttribute('aria-pressed', String(!showingProtection));
  if (showingProtection) updateProtection('status');
}

refresh.addEventListener('click', () => send({ action: 'list' }));
search.addEventListener('input', renderGroups);
showGroups.addEventListener('click', () => selectTab(false));
showProtection.addEventListener('click', () => selectTab(true));
protectionRefresh.addEventListener('click', () => updateProtection('status'));
block.addEventListener('click', () => updateProtection('block'));
resume.addEventListener('click', () => updateProtection('resume'));
window.setInterval(() => {
  if (!protection.hidden && !document.hidden) updateProtection('status');
}, 2500);
send({ action: 'list' });
