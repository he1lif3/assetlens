/* AssetLens 前端：无框架，直接静态托管 */
const $ = (id) => document.getElementById(id);
const state = {
  rows: [], total: 0, page: 1, pageSize: 50,
  assetView: 'grouped', expandedGroups: new Set(),
  facets: { ports: [], services: [], products: [] },
  meta: null, pollTimer: null,
  profiles: [], maxProbes: 2000000, estimate: null, estimateTimer: null,
  pane: 'paneAssets',
  trend: { scheduleId: null, scanId: null, metric: 'hosts', schedules: [],
           series: [], scopeChanges: [], ready: false },
  cve: { page: 1, pageSize: 50, total: 0, pollTimer: null, meta: null,
         byId: {}, modalId: null, modalGroups: [] },
  fp: { data: null, tab: 'http', q: '' },
  me: null, users: null, pwdTarget: null,
  sched: { rows: [], editing: null, serverTime: null, previewTimer: null,
           weekdays: [1, 2, 3, 4, 5], meta: null },
  cveSched: { rows: [], editing: null, previewTimer: null,
              weekdays: [1, 2, 3, 4, 5], meta: null },
  notify: { meta: null, rules: [], history: [], chEditing: null,
            ruleEditing: null, schedSelected: [] }
};

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// 图标优先级：产品官方图标（随镜像分发）> 这台机器自己的站点 favicon > 不显示
const SITE_ICON_RE = /^[0-9a-f]{8,64}\.(ico|png|gif|jpg)$/i;

function svcIconSrc(r) {
  if (r.product_icon) return `/static/product-icons/${encodeURIComponent(r.product_icon)}`;
  if (r.icon) return `/api/icon/${encodeURIComponent(r.icon)}`;
  return '';
}

function svcIconHtml(r, cls = 'svc-icon') {
  const src = svcIconSrc(r);
  if (!src) return '';
  // 产品图标文件缺失（换过数据卷 / 手工清理）时退回这台机器的站点图标，再失败就隐藏，不留破图
  const site = SITE_ICON_RE.test(r.icon || '') ? r.icon : '';
  const fb = (r.product_icon && site) ? ` data-fallback="/api/icon/${site}"` : '';
  const onerr = ' onerror="var f=this.dataset.fallback;if(f){delete this.dataset.fallback;this.src=f}'
    + 'else{this.style.display=\'none\'}"';
  return `<img class="${cls}" src="${src}" alt="" loading="lazy"${fb}${onerr}>`;
}

async function api(path, options = {}) {
  const opts = Object.assign({}, options);
  const silent = !!opts.silent;
  delete opts.silent;
  const headers = Object.assign({}, opts.headers || {});
  if (opts.body && typeof opts.body === 'object' && !(opts.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  const r = await fetch(path, Object.assign({}, opts, { headers }));
  if (!r.ok) {
    let detail = r.statusText;
    try { detail = (await r.json()).detail || detail; } catch (e) {}
    if (r.status === 401 && !silent) showAuth('登录已过期，请重新登录');
    const err = new Error(detail || ('HTTP ' + r.status));
    err.status = r.status;
    throw err;
  }
  return r.json();
}

const ROLE_LABEL = { viewer: '只读', operator: '运维', admin: '管理员' };

function showAuth(message) {
  const overlay = $('authOverlay');
  if (!overlay.hidden) { $('authErr').textContent = message || $('authErr').textContent; return; }
  overlay.hidden = false;
  $('authErr').textContent = message || '';
  const input = $('authUser');
  if (input) input.focus();
}

// 只用用户名 + 口令登录：成功后由 init() 关闭遮罩
async function submitAuth(ev) {
  if (ev) ev.preventDefault();
  $('authErr').textContent = '';
  $('authBtn').disabled = true;
  try {
    const username = $('authUser').value.trim();
    const password = $('authPass').value;
    if (!username || !password) { $('authErr').textContent = '请填写用户名和口令'; return; }
    try {
      await api('/api/login', { method: 'POST', body: { username, password }, silent: true });
      state.me = await api('/api/me', { silent: true });
    } catch (e) {
      $('authErr').textContent = e.message || '登录失败';
      return;
    }
    $('authPass').value = '';
    await init();
  } finally {
    $('authBtn').disabled = false;
  }
}

$('authForm').addEventListener('submit', submitAuth);
$('showToken').onchange = (e) => {
  $('authPass').type = e.target.checked ? 'text' : 'password';
};
$('logoutBtn').onclick = async () => {
  try { await api('/api/logout', { method: 'POST', silent: true }); } catch (e) {}
  state.me = null;
  location.reload();
};

// ---------- 侧栏导航 ----------
function showPane(id) {
  if (!document.getElementById(id)) id = 'paneAssets';
  // 账号管理只有管理员能进，其它角色直接落到资产清单
  if (id === 'paneUsers' && !(state.me && state.me.can_admin)) id = 'paneAssets';
  state.pane = id;
  document.querySelectorAll('.nav-item').forEach(b =>
    b.classList.toggle('active', b.dataset.pane === id));
  document.querySelectorAll('.pane').forEach(p => { p.hidden = p.id !== id; });
  if (history.replaceState) history.replaceState(null, '', '#' + id.replace('pane', '').toLowerCase());
  if (id === 'paneTrend') loadTrend();
  if (id === 'paneFinger') loadFingerprints();
  if (id === 'paneCve') loadCve();
  if (id === 'paneSchedule') loadSchedules();
  if (id === 'paneCveSchedule') loadCveSchedules();
  if (id === 'paneNotify') loadNotify();
  if (id === 'paneUsers') loadUsers().catch(e => console.error('用户列表加载失败', e));
}
document.querySelectorAll('.nav-item').forEach(btn => {
  btn.onclick = () => showPane(btn.dataset.pane);
});

function tagChip(f, index) {
  const cls = ['', 'green', 'purple', 'orange'][index % 4];
  return `<span class="tag ${cls}" title="${esc(f.category || '')}">${esc(f.name)}${f.version ? ' ' + esc(f.version) : ''}</span>`;
}

// 未命中指纹时标题列的兜底展示：绝不把二进制/乱码糊到表格里
function bannerHint(r) {
  const b = (r.banner || '').trim();
  if (!b) return '<span class="muted small">未命中指纹</span>';
  if (b.startsWith('二进制协议响应') || b.indexOf('HEX:') >= 0) {
    return '<span class="muted small">二进制协议响应 · 点击查看证据</span>';
  }
  const clean = b.replace(/[\uFFFD\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim();
  if (!clean) return '<span class="muted small">无可读响应</span>';
  return `<span class="muted small" title="${esc(clean.slice(0, 300))}">${esc(clean.slice(0, 64))}</span>`;
}

function sevOfScore(score) {
  if (!score) return '';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

function renderStats(s) {
  $('statHosts').textContent = s.hosts;
  $('statServices').textContent = s.services;
  $('statWeb').textContent = s.web_services;
  $('statIdentified').textContent = s.identified;
  $('statOffline').textContent = s.offline != null ? s.offline : 0;
  const cve = s.cve || { high: 0, cves: 0, kev: 0 };
  $('statCve').textContent = cve.high || 0;
  $('statCve').title = `严重/高危条目 ${cve.high || 0}，涉及 ${cve.cves || 0} 个 CVE，其中 KEV ${cve.kev || 0} 条`;
  $('statUpdated').textContent = s.last_updated ? s.last_updated.replace('T', ' ').slice(0, 19) : '-';

  const badge = $('cveBadge');
  if (cve.cves) { badge.hidden = false; badge.textContent = cve.cves; }
  else { badge.hidden = true; }

  const sc = s.schedules || { total: 0, active: 0 };
  const sb = $('schedBadge');
  if (sc.active) { sb.hidden = false; sb.textContent = sc.active; }
  else { sb.hidden = true; }
}

function renderBars(el, data, alt) {
  if (!data || !data.length) { el.innerHTML = '<div class="muted small">暂无数据</div>'; return; }
  const max = Math.max(...data.map(d => d.count), 1);
  el.innerHTML = data.map(d => `
    <div class="bar-row">
      <div class="bar-label" title="${esc(d.port || d.product)}">${esc(d.port || d.product)}</div>
      <div class="bar-track"><div class="bar-fill ${alt ? 'alt' : ''}" style="width:${Math.max(3, d.count / max * 100)}%"></div></div>
      <div class="bar-num">${d.count}</div>
    </div>`).join('');
}

async function loadOverview() {
  const [stats, facets, scans] = await Promise.all([
    api('/api/stats'), api('/api/facets'), api('/api/scans')
  ]);
  renderStats(stats);
  renderBars($('chartPorts'), stats.top_ports, false);
  renderBars($('chartProducts'), stats.top_products, true);
  state.facets = facets;

  const fill = (el, list, label, fmt) => {
    const keep = el.value;
    el.innerHTML = `<option value="">${label}</option>` + list.map(v =>
      `<option value="${esc(v)}">${esc(fmt ? fmt(v) : v)}</option>`).join('');
    if (list.includes(Number(keep)) || list.includes(keep)) el.value = keep;
  };
  fill($('filterPort'), facets.ports, '全部端口');
  fill($('filterService'), facets.services, '全部服务');
  fill($('filterProduct'), facets.products, '全部产品');

  $('scanRows').innerHTML = scans.rows.length ? scans.rows.map(s => {
    const src = s.trigger_type === 'schedule'
      ? `<span class="pill on">定时</span>${s.schedule_name ? `<div class="muted small">${esc(s.schedule_name)}</div>` : ''}`
      : '<span class="pill">手动</span>';
    // 点「趋势」跳到该轮所属定时计划的走势页
    const chg = s.snapshot_count
      ? `<button class="linkbtn" data-chg="${s.id}">趋势</button>`
        + `<div class="muted small">${s.snapshot_count} 项快照</div>`
      : '<span class="muted small">—</span>';
    return `
    <tr>
      <td>${esc(s.targets)}</td>
      <td class="muted small">${esc(s.port_spec || '')}</td>
      <td class="muted small">${src}</td>
      <td class="muted small">${esc((s.started_at || '').replace('T', ' ').slice(0, 19))}</td>
      <td><span class="badge ${esc(s.status)}">${esc(s.status)}</span></td>
      <td class="muted small">${s.hosts_found} 主机 / ${s.services_found} 服务</td>
      <td>${chg}</td>
    </tr>`;
  }).join('') : '<tr><td colspan="7" class="empty">还没有扫描记录</td></tr>';
}

async function loadAssets() {
  const params = new URLSearchParams();
  const q = $('filterQ').value.trim();
  const port = $('filterPort').value;
  const service = $('filterService').value;
  const product = $('filterProduct').value;
  const st = $('filterState').value;
  // 版本筛选：组件名与版本号都填才做比较；只填组件名时退化为按产品名过滤
  const verProduct = ($('verProduct')?.value || '').trim();
  const verOp = $('verOp')?.value || '';
  const verVer = ($('verVer')?.value || '').trim();
  // 空筛选不要拼进 URL：后端 port 是数值，port= 会触发 422 让整张清单加载失败
  if (q) params.set('q', q);
  if (port) params.set('port', port);
  if (service) params.set('service', service);
  if (product) params.set('product', product);
  if (verProduct && verVer) {
    params.set('product', verProduct);
    params.set('ver_op', verOp || 'le');
    params.set('ver_ver', verVer);
  } else if (verProduct && !product) {
    params.set('product', verProduct);
  }
  if (st && st !== 'online') params.set('state', st);
  params.set('limit', state.pageSize);
  params.set('offset', (state.page - 1) * state.pageSize);
  const grouped = state.assetView === 'grouped';
  const endpoint = grouped ? '/api/assets/grouped' : '/api/assets';
  // 版本筛选命中判定：用于合并视图里高亮命中的端口 chip
  const hitVer = (verProduct && verVer) ? { product: verProduct.toLowerCase(), op: verOp || 'le', ver: verVer } : null;
  try {
    const data = await api(endpoint + '?' + params.toString());
    state.rows = data.rows;
    state.total = data.total;
    const unit = grouped ? '台主机' : '条';
    $('assetCount').textContent = `共 ${data.total} ${unit}`;
    const pages = Math.max(1, Math.ceil(data.total / state.pageSize));
    $('pageInfo').textContent = `第 ${state.page} / ${pages} 页`;
    $('assetHead').innerHTML = grouped
      ? '<tr><th style="width:170px">IP 地址</th><th>端口 / 服务 / 版本</th><th style="width:110px">风险</th><th style="width:126px">最近发现</th></tr>'
      : '<tr><th style="width:150px">IP 地址</th><th style="width:74px">端口</th><th style="width:110px">服务</th><th style="width:150px">产品 / 版本</th><th>标题 / 指纹</th><th style="width:120px">风险</th><th style="width:126px">最近发现</th></tr>';

    if (grouped) {
      $('assetRows').innerHTML = data.rows.length
        ? data.rows.map((g, i) => renderGroupRow(g, i, hitVer)).join('')
        : '<tr><td colspan="4" class="empty">没有匹配的资产，先发起一次扫描吧</td></tr>';
      bindGroupRows(data.rows);
    } else {
      $('assetRows').innerHTML = state.rows.length ? state.rows.map((r, i) => {
        const offline = r.state === 'offline';
        const risk = riskCell(r);
        const icon = svcIconHtml(r);
        return `
      <tr data-index="${i}" class="${offline ? 'row-offline' : ''}">
        <td class="ip-cell">${esc(r.ip)}${r.hostname ? `<div class="muted small">${esc(r.hostname)}</div>` : ''}
          ${offline ? '<div><span class="badge offline">离线</span></div>' : ''}</td>
        <td class="port-cell">${r.port}</td>
        <td>${esc(r.service || '-')}${tlsFlagHtml(r)}</td>
        <td>${r.product
            ? `<div class="prod-cell">${icon}<div><strong>${esc(r.product)}</strong>${r.version ? `<div class="muted small">${esc(r.version)}</div>` : ''}</div></div>`
            : '<span class="muted">-</span>'}</td>
        <td class="title-cell">
          ${r.title ? `<span class="t">${esc(r.title)}</span>` : ''}
          ${(r.fingerprints || []).map((f, j) => tagChip(f, j)).join('') || bannerHint(r)}
        </td>
        <td class="risk-cell">${risk}</td>
        <td class="muted small">${esc((r.last_seen || '').replace('T', ' ').slice(0, 19))}</td>
      </tr>`;
      }).join('') : '<tr><td colspan="7" class="empty">没有匹配的资产，先发起一次扫描吧</td></tr>';
      $('assetRows').querySelectorAll('tr[data-index]').forEach(tr => {
        tr.onclick = () => showDetail(state.rows[Number(tr.dataset.index)]);
      });
    }
  } catch (e) {
    $('assetCount').textContent = '加载失败：' + e.message;
  }
}

function riskCell(r) {
  return (r.cve_count && r.cve_count > 0)
    ? `<span class="n sev ${sevOfScore(r.cve_max)}">${r.cve_count}</span>`
      + (r.cve_kev ? ' <span class="kev-chip">KEV</span>' : '')
    : '<span class="muted">-</span>';
}

// 判断某个服务是否命中版本筛选（前端高亮用，逻辑与后端 vercmp 对齐）
function svcHitVersion(r, hit) {
  if (!hit) return false;
  if (!(r.product || '').toLowerCase().includes(hit.product)) return false;
  const parse = (s) => {
    const m = String(s || '').trim().toLowerCase().replace(/^v/, '').match(/\d+/g);
    return m ? m.map(Number) : null;
  };
  const a = parse(r.version), b = parse(hit.ver);
  if (!a || !b) return false;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i] || 0, y = b[i] || 0;
    if (x < y) return hit.op === 'le' || hit.op === 'lt';
    if (x > y) return hit.op === 'ge' || hit.op === 'gt';
  }
  return hit.op === 'le' || hit.op === 'eq' || hit.op === 'ge';
}

function portChipHtml(s, hit) {
  const matched = svcHitVersion(s, hit);
  const cls = 'port-chip' + (hit ? (matched ? ' hit' : ' off') : '');
  let inner = `<span class="pc-port">${s.port}</span>`;
  if (s.service) inner += `<span class="pc-svc">${esc(s.service)}</span>`;
  if (s.product) inner += `<span class="pc-ver">${esc(s.product)}${s.version ? ' ' + esc(s.version) : ''}</span>`;
  return `<span class="${cls}" data-svc="${s.id}" title="${esc([s.service, s.product, s.version].filter(Boolean).join(' / ') || '端口 ' + s.port)}">${inner}</span>`;
}

function renderGroupRow(g, i, hit) {
  const MAX = 8;
  const svcs = g.services || [];
  const shown = svcs.slice(0, MAX);
  const chips = shown.map(s => portChipHtml(s, hit)).join('');
  const more = svcs.length > MAX
    ? `<span class="group-more" data-more="${i}">+${svcs.length - MAX} 个</span>` : '';
  return `
    <tr class="group-row" data-group="${i}">
      <td class="ip-cell"><span class="group-ip" data-group="${i}">${esc(g.ip)} ▾</span>
        ${g.hostname ? `<div class="muted small">${esc(g.hostname)}</div>` : ''}
        <div class="g-meta">${svcs.length} 个端口${g.state === 'offline' ? ' · 离线' : ''}</div></td>
      <td>${chips}${more}</td>
      <td class="risk-cell">${riskCell(g)}</td>
      <td class="muted small">${esc((g.last_seen || '').replace('T', ' ').slice(0, 19))}</td>
    </tr>
    <tr class="subrow" data-sub="${i}" hidden>
      <td colspan="4"><div class="subrow-inner"><table>
        <thead><tr><th style="width:80px">端口</th><th style="width:130px">服务</th><th>产品 / 版本</th><th style="width:90px">风险</th><th style="width:130px">最近发现</th></tr></thead>
        <tbody>${svcs.map(s => `
          <tr data-svc="${s.id}">
            <td><span class="linkport">${s.port}</span></td>
            <td>${esc(s.service || '-')}</td>
            <td>${s.product ? esc(s.product) + (s.version ? ' <span class="muted small">' + esc(s.version) + '</span>' : '') : '<span class="muted">-</span>'}</td>
            <td>${riskCell(s)}</td>
            <td class="muted small">${esc((s.last_seen || '').replace('T', ' ').slice(0, 19))}</td>
          </tr>`).join('')}</tbody>
      </table></div></td>
    </tr>`;
}

function bindGroupRows(groups) {
  // 点击端口 chip 或子行端口 → 进详情抽屉
  $('assetRows').querySelectorAll('[data-svc]').forEach(el => {
    el.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const svcId = Number(el.dataset.svc);
      let found = null;
      for (const g of groups) {
        found = (g.services || []).find(s => s.id === svcId);
        if (found) break;
      }
      if (found) showDetail(found);
    });
  });
  // 点击 IP / 展开更多 → 展开或收起子行
  const toggle = (idx) => {
    const sub = $('assetRows').querySelector(`tr[data-sub="${idx}"]`);
    if (!sub) return;
    const willShow = sub.hidden;
    sub.hidden = !willShow;
    if (willShow) state.expandedGroups.add(idx); else state.expandedGroups.delete(idx);
  };
  $('assetRows').querySelectorAll('[data-group]').forEach(el => {
    el.addEventListener('click', (ev) => { ev.stopPropagation(); toggle(el.dataset.group); });
  });
  $('assetRows').querySelectorAll('[data-more]').forEach(el => {
    el.addEventListener('click', (ev) => { ev.stopPropagation(); toggle(el.dataset.more); });
  });
  // 翻页后恢复之前展开的分组
  state.expandedGroups.forEach(idx => {
    const sub = $('assetRows').querySelector(`tr[data-sub="${idx}"]`);
    if (sub) sub.hidden = false;
  });
}

function tlsFlagHtml(r) {
  const t = r.tls_detail || {};
  const d = r.tls_days_left;
  if (d === null || d === undefined) return '';
  if (d < 0) return '<span class="tls-flag bad">证书过期</span>';
  if (d <= 30) return `<span class="tls-flag warn">证书 ${d} 天</span>`;
  if (t.self_signed) return '<span class="tls-flag">自签名</span>';
  return '';
}

function tlsSectionHtml(r) {
  const t = r.tls_detail || {};
  if (!t || !Object.keys(t).length) return '';
  const d = r.tls_days_left;
  let state;
  if (d === null || d === undefined) state = '<span class="tls-flag">有效期未知</span>';
  else if (d < 0) state = `<span class="tls-flag bad">已过期 ${Math.abs(d)} 天</span>`;
  else if (d <= 30) state = `<span class="tls-flag warn">剩余 ${d} 天</span>`;
  else state = `<span class="tls-flag ok">剩余 ${d} 天</span>`;
  if (t.self_signed) state += '<span class="tls-flag warn">自签名</span>';
  const subj = t.subject || {}, iss = t.issuer || {};
  const fmt = (v) => esc((v || '').replace('T', ' '));
  const rows = [
    ['主体', [subj.cn, subj.o, subj.ou].filter(Boolean).join(' · ')],
    ['颁发者', [iss.cn, iss.o].filter(Boolean).join(' · ')],
    ['有效期', t.not_before || t.not_after ? `${t.not_before || '?'} → ${t.not_after || '?'}` : ''],
    ['序列号', t.serial],
    ['签名算法', t.sig_alg],
    ['公钥', t.key],
    ['协议', [t.version, t.cipher].filter(Boolean).join(' / ')],
    ['SHA256', t.sha256],
  ];
  const san = (t.san || []).map(x => `<span class="tag">${esc(x)}</span>`).join('');
  return `
    <div class="section-label">TLS 证书</div>
    <div class="tls-card">
      <div class="tls-head">${state}</div>
      <div class="kv tls-kv">${rows.map(([k, v]) => {
        const val = k === '有效期'
          ? `${fmt(t.not_before)} → ${fmt(t.not_after)}`
          : esc(v || '-');
        return `<div class="k">${esc(k)}</div><div class="v">${val}</div>`;
      }).join('')}</div>
      ${san ? `<div class="section-label">SAN（${(t.san || []).length}）</div><div class="tls-san">${san}</div>` : ''}
    </div>`;
}

async function showDetail(r) {
  const ev = r.evidence || {};
  const kv = [
    ['IP', r.ip], ['端口', `${r.port}/${r.protocol}`], ['服务', r.service],
    ['产品', r.product], ['版本', r.version], ['标题', r.title],
    ['主机名', r.hostname], ['操作系统', r.os], ['MAC', r.mac],
    ...((r.tls_detail && Object.keys(r.tls_detail).length) ? []
        : [['TLS CN', r.tls_cn], ['TLS 颁发者', r.tls_issuer]]),
    ['状态', r.state === 'offline' ? `离线（连续 ${r.miss_count || 0} 轮未发现）` : '在线'],
    ['首次发现', (r.first_seen || '').replace('T', ' ')],
    ['最近发现', (r.last_seen || '').replace('T', ' ')]
  ];
  const titleIcon = svcIconHtml(r);
  $('detailTitle').innerHTML = `${titleIcon}${esc(r.ip)}:${r.port}`;
  $('detailBody').innerHTML = `
    ${ev.protocol_note ? `<div class="probe-note">${esc(ev.protocol_note)}</div>` : ''}
    <div class="kv">${kv.map(([k, v]) => `<div class="k">${esc(k)}</div><div class="v">${esc(v || '-')}</div>`).join('')}</div>
    ${tlsSectionHtml(r)}
    <div class="section-label">已知漏洞（按 CVSS 排序）</div>
    <div id="detailCves" class="muted small">加载中…</div>
    <div class="section-label">命中的指纹 (${(r.fingerprints || []).length})</div>
    <div>${(r.fingerprints || []).map((f, i) => tagChip(f, i)).join('') || '<span class="muted">无</span>'}</div>
    <div class="section-label">匹配证据</div>
    <pre>${esc(JSON.stringify(ev, null, 2))}</pre>
    <div class="section-label">服务 Banner</div>
    <pre>${esc(r.banner || '(空)')}</pre>`;
  $('detailDrawer').hidden = false;

  try {
    const data = await api(`/api/assets/${r.id}/cves`);
    const box = $('detailCves');
    if (!box) return;
    const cves = data.rows || [];
    box.className = '';
    box.innerHTML = cves.length ? cves.map(c => `
      <div class="cve-list-item">
        <span class="cve-id">${esc(c.cve_id)}</span>
        <span class="sev ${esc(c.severity)}">${esc(c.severity)}</span>
        ${c.cvss ? `<span class="muted small">CVSS ${c.cvss}</span>` : ''}
        ${c.kev ? '<span class="kev-chip">在野利用</span>' : ''}
        <div class="sum">${esc((c.summary || '').slice(0, 160))}</div>
      </div>`).join('')
      : '<span class="muted">未关联到已知 CVE（或尚未执行漏洞自查）</span>';
  } catch (e) {
    const box = $('detailCves');
    if (box) box.textContent = '读取失败：' + e.message;
  }
}
$('closeDetail').onclick = () => { $('detailDrawer').hidden = true; };

function renderProgress(p, finished) {
  let pct;
  if (typeof p.pct === 'number') pct = p.pct;
  else if (p.stage === 'done') pct = 100;
  else if (p.total) pct = Math.round(p.done / p.total * 100);
  else pct = 0;
  // 完成或取消一律收口到 100%，否则最后一次轮询落在结束后会永远停在旧值
  if (finished && (p.stage === 'done' || p.stage === 'cancelled')) pct = 100;
  pct = Math.max(0, Math.min(100, pct));
  $('progressWrap').hidden = false;
  $('progressFill').style.width = pct + '%';
  $('progressPct').textContent = pct + '%';
  // 定时计划触发的扫描要标出来，否则手机会以为是自己点的那一轮
  const who = (p.trigger_type === 'schedule' && p.schedule_name)
    ? `定时计划「${p.schedule_name}」 · ` : '';
  $('progressMsg').textContent = who + (p.message || (p.stage === 'done' ? '扫描完成' : ''));
}

async function pollScan() {
  try {
    const p = await api('/api/scan/status');
    const finished = !p.running;
    if (finished && p.stage === 'idle') { $('progressWrap').hidden = true; return; }
    renderProgress(p, finished);          // 运行中与已结束都要渲染
    if (!finished) return;
    if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
    $('startScan').disabled = false;
    $('stopScan').disabled = true;
    if (p.stage === 'done' || p.stage === 'cancelled') {
      state.page = 1;                    // 新数据从第一页看起
      try { await loadOverview(); await loadAssets(); }
      catch (e) { $('scanError').textContent = '刷新资产失败：' + e.message; }
      if (state.pane === 'paneSchedule') loadSchedules().catch(() => {});
      loadTrend().catch(() => {});          // 新一轮入库，趋势页跟着刷新
    }
  } catch (e) {
    $('scanError').textContent = '获取进度失败：' + e.message;
  }
}

// ---------- 端口集预设 ----------
const num = (n) => Number(n || 0).toLocaleString('en-US');

function currentProfile() {
  const v = $('ports').value.trim().toLowerCase();
  return state.profiles.find(p => p.id === v) || null;
}

// 手改表达式后，下拉自动切到「自定义」；反过来选中预设则回填表达式
function syncProfileSelect() {
  const v = $('ports').value.trim().toLowerCase();
  const hit = state.profiles.some(p => p.id === v);
  if ($('portProfile').options.length) $('portProfile').value = hit ? v : 'custom';
}

function renderPortHint(est, error, note) {
  const box = $('portHint');
  const p = currentProfile();
  const name = p ? `${esc(p.name)} · ${num(p.count)} 个端口` : '自定义端口表达式';
  const desc = p ? esc(p.description) : '直接填写端口或范围，多个用逗号分隔。';
  let cls = 'port-hint';
  let extra = '';

  if (error) {
    cls += ' error';
    extra = `<div class="ph-line">${esc(error)}</div>`;
  } else if (est) {
    if (est.over_limit) cls += ' error';
    else if (est.caution || est.probes > 200000) cls += ' warn';
    const line = `预计 ${num(est.hosts)} 台主机 × ${num(est.ports)} 个端口 = <strong>${num(est.probes)}</strong> 次 TCP 连接`;
    extra = `<div class="ph-line">${line}</div>`;
    if (est.over_limit) {
      extra += `<div class="ph-line">⚠ 超过单次上限 ${num(state.maxProbes)} 次连接，后端会拒绝执行。请缩小网段或拆分批次。</div>`;
    } else if (est.caution || est.probes > 200000) {
      extra += `<div class="ph-line">⚠ 连接量与耗时较大，建议先对单台主机验证，并适当调低并发。</div>`;
    }
  } else if (note) {
    extra = `<div class="ph-desc">${esc(note)}</div>`;
  }
  box.className = cls;
  box.innerHTML = `<div class="ph-line">${name}</div><div class="ph-desc">${desc}</div>${extra}`;
  box.hidden = false;
}

async function updateEstimate() {
  // 页面刚打开、目标还空着时不要打出红色报错，给一句中性引导即可
  if (!$('targets').value.trim()) {
    state.estimate = null;
    renderPortHint(null, null, '填写目标后自动估算扫描量');
    return;
  }
  try {
    const est = await api('/api/scan/estimate', {
      method: 'POST',
      body: { targets: $('targets').value, ports: $('ports').value.trim() || 'common' }
    });
    state.estimate = est.error ? null : est;
    renderPortHint(state.estimate, est.error);
  } catch (e) {
    state.estimate = null;
    renderPortHint(null, e.message);
  }
}

function scheduleEstimate() {
  if (state.estimateTimer) clearTimeout(state.estimateTimer);
  state.estimateTimer = setTimeout(updateEstimate, 350);
}

async function loadPortProfiles() {
  const info = await api('/api/port-profiles');
  state.profiles = info.profiles || [];
  state.maxProbes = info.max_probes || 2000000;
  const opts = state.profiles.map(p =>
    `<option value="${esc(p.id)}">${esc(p.name)} · ${num(p.count)} 端口</option>`).join('');
  $('portProfile').innerHTML = opts + '<option value="custom">自定义表达式…</option>';
  // 定时计划的端口集下拉只列预设（计划不支持「自定义表达式…」这种占位项）
  $('schedPortProfile').innerHTML = opts;
  // 页面初始/旧缓存里的值不认识时，回落到服务端配置的默认端口集
  const known = state.profiles.some(p => p.id === $('ports').value.trim().toLowerCase());
  if (!known) $('ports').value = info.default || (state.profiles[0] || {}).id || 'common';
  syncProfileSelect();
  if (!$('schedPortProfile').value) {
    $('schedPortProfile').value = info.default || (state.profiles[0] || {}).id || 'common';
  }
  await updateEstimate();
}

$('portProfile').addEventListener('change', () => {
  if ($('portProfile').value !== 'custom') {
    $('ports').value = $('portProfile').value;
  } else {
    $('ports').focus();
    $('ports').select();
  }
  updateEstimate();
});
$('ports').addEventListener('input', () => { syncProfileSelect(); scheduleEstimate(); });
$('targets').addEventListener('input', scheduleEstimate);

$('startScan').onclick = async () => {
  // 高风险/超量的扫描在禁用按钮之前先二次确认，取消时界面保持可操作
  const est = state.estimate;
  if (est && (est.over_limit || (est.caution && est.probes > 200000))) {
    const msg = est.over_limit
      ? `本次预计 ${num(est.probes)} 次连接，已超过单次上限 ${num(state.maxProbes)}，服务端会拒绝执行。\n建议缩小目标网段或拆分批次。仍要提交吗？`
      : `全端口扫描：${num(est.hosts)} 台主机 × ${num(est.ports)} 端口 ≈ ${num(est.probes)} 次连接，耗时可能很长。\n确认开始？`;
    if (!confirm(msg)) return;
  }
  $('scanError').textContent = '';
  $('startScan').disabled = true;
  $('stopScan').disabled = false;
  $('progressWrap').hidden = false;
  $('progressFill').style.width = '0%';
  try {
    await api('/api/scan', {
      method: 'POST',
      body: {
        targets: $('targets').value,
        ports: $('ports').value.trim() || 'common',
        concurrency: Number($('concurrency').value) || 250
      }
    });
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(pollScan, 1200);
    await pollScan();                 // 立刻拉一次，不用等第一个 1.2 秒
  } catch (e) {
    $('scanError').textContent = e.message;
    $('startScan').disabled = false;
    $('stopScan').disabled = true;
  }
};

$('stopScan').onclick = async () => {
  try { await api('/api/scan/stop', { method: 'POST' }); }
  catch (e) { $('scanError').textContent = e.message; }
};

// 清空资产：入口收在折叠区里，且必须显式输入 CLEAR 才能提交
function resetClearConfirm() {
  $('clearConfirm').hidden = true;
  $('clearData').hidden = false;
  $('clearWord').value = '';
  $('clearDo').disabled = true;
  $('clearErr').textContent = '';
}

$('clearData').onclick = async () => {
  $('clearData').hidden = true;
  $('clearConfirm').hidden = false;
  $('clearWord').value = '';
  $('clearDo').disabled = true;
  $('clearErr').textContent = '';
  $('clearCount').textContent = '…';
  $('clearWord').focus();
  try {
    const s = await api('/api/stats');
    $('clearCount').textContent = num(s.services);
  } catch (e) {
    $('clearCount').textContent = '（数量获取失败）';
  }
};
$('clearCancel').onclick = resetClearConfirm;
$('clearWord').addEventListener('input', () => {
  $('clearDo').disabled = $('clearWord').value.trim() !== 'CLEAR';
});
$('clearWord').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !$('clearDo').disabled) { e.preventDefault(); $('clearDo').click(); }
});
$('clearDo').onclick = async () => {
  if ($('clearWord').value.trim() !== 'CLEAR') return;
  $('clearDo').disabled = true;
  $('clearErr').textContent = '';
  try {
    await api('/api/clear', { method: 'POST', body: { confirm: 'CLEAR' } });
    resetClearConfirm();
    $('dangerZone').open = false;
    state.page = 1;
    await loadOverview();
    await loadAssets();
  } catch (e) {
    $('clearErr').textContent = '清空失败：' + e.message;
    $('clearDo').disabled = false;
  }
};

document.querySelectorAll('#assetViewSwitch .vs-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const view = btn.dataset.view;
    if (view === state.assetView) return;
    state.assetView = view;
    state.expandedGroups.clear();
    state.page = 1;
    document.querySelectorAll('#assetViewSwitch .vs-btn').forEach(b => b.classList.toggle('on', b === btn));
    loadAssets();
  });
});

function updateVerHint() {
  const el = $('verHint'); if (!el) return;
  const p = ($('verProduct')?.value || '').trim();
  const op = $('verOp')?.value || 'le';
  const v = ($('verVer')?.value || '').trim();
  const sym = { le: '≤', lt: '<', eq: '=', ge: '≥', gt: '>' }[op] || '≤';
  if (p && v) el.textContent = `筛选：${p} ${sym} ${v}`;
  else if (p) el.textContent = '只看该组件的全部版本（填版本号可做区间比较）';
  else if (v) el.textContent = '请先填组件名';
  else el.textContent = '按数字段比较，可只填组件名看全部版本';
}
['filterQ', 'filterPort', 'filterService', 'filterProduct', 'filterState',
 'verProduct', 'verOp', 'verVer'].forEach(id => {
  $(id)?.addEventListener('input', () => { updateVerHint(); state.page = 1; loadAssets(); });
});
$('resetFilter').onclick = () => {
  ['filterQ', 'filterPort', 'filterService', 'filterProduct',
   'verProduct', 'verOp', 'verVer'].forEach(id => { if ($(id)) $(id).value = ''; });
  $('filterState').value = 'online';
  updateVerHint();
  state.page = 1; loadAssets();
};
$('verClear')?.addEventListener('click', () => {
  ['verProduct', 'verOp', 'verVer'].forEach(id => { $(id).value = ''; });
  updateVerHint();
  state.page = 1; loadAssets();
});
$('prevPage').onclick = () => { if (state.page > 1) { state.page--; loadAssets(); } };
$('nextPage').onclick = () => {
  if (state.page * state.pageSize < state.total) { state.page++; loadAssets(); }
};

// ---------- 资产趋势（按定时任务看每一轮的走势） ----------
const TREND_METRICS = [
  { key: 'hosts', label: '存活主机', unit: '台', color: '#58a6ff' },
  { key: 'services', label: '开放服务', unit: '个', color: '#bc8cff' },
  { key: 'web', label: 'Web 服务', unit: '个', color: '#3fb950' },
  { key: 'cve', label: '关联 CVE', unit: '个', color: '#d29922' },
];
const TREND_DELTA_COLORS = { new: '#58a6ff', gone: '#f85149', chg: '#d29922' };

function trendAt(s) {
  return (s.at || '').replace('T', ' ').slice(5, 16);      // MM-DD HH:MM
}

function trendFullAt(s) {
  return (s.at || '').replace('T', ' ').slice(0, 19);
}

function trendChg(v, suffix) {
  if (!v) return '<span class="muted">±0</span>';
  return `<span class="trend-chg ${v > 0 ? 'up' : 'down'}">${v > 0 ? '+' : ''}${v}${suffix || ''}</span>`;
}

// 把上界取整到「好看」的刻度，避免折线贴着顶边或刻度出现 3.7 这种数字
function niceMax(max) {
  if (max <= 4) return 4;
  const pow = Math.pow(10, Math.floor(Math.log10(max)));
  for (const k of [1, 2, 2.5, 5, 10]) {
    const step = k * pow;
    if (max / step <= 4) return Math.ceil(max / step) * step;
  }
  return Math.ceil(max / pow) * pow;
}

function lineChart(el, series, metric) {
  el.innerHTML = '';
  if (!series.length) { el.innerHTML = '<div class="muted small">暂无轮次</div>'; return; }
  const pts = series.map(s => ({ value: Number(s[metric.key] || 0) }));
  const W = 1000, H = 300, PL = 46, PR = 18, PT = 16, PB = 32;
  const iw = W - PL - PR, ih = H - PT - PB;
  const n = pts.length;
  const max = niceMax(Math.max(1, ...pts.map(p => p.value)));
  const X = i => (n === 1 ? PL + iw / 2 : PL + iw * i / (n - 1));
  const Y = v => PT + ih - ih * (v / max);
  const line = pts.map((p, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)},${Y(p.value).toFixed(1)}`).join(' ');
  const area = n === 1 ? ''
    : `${line} L${X(n - 1).toFixed(1)},${PT + ih} L${X(0).toFixed(1)},${PT + ih} Z`;
  const gid = 'trend-fill-' + metric.key;

  let grid = '';
  for (let k = 0; k <= 4; k++) {
    const v = max * k / 4, y = Y(v);
    grid += `<line x1="${PL}" y1="${y.toFixed(1)}" x2="${W - PR}" y2="${y.toFixed(1)}"
              stroke="#30363d" stroke-width="1"${k ? ' stroke-dasharray="3 4"' : ''}/>`
      + `<text x="${PL - 8}" y="${(y + 3.5).toFixed(1)}" fill="#8b949e" font-size="11"
              text-anchor="end">${Math.round(v)}</text>`;
  }

  // X 轴最多 6 个标签，轮次多了就隔几个取一个，最后一点单独补上
  const stepX = n <= 6 ? 1 : Math.ceil((n - 1) / 5);
  const idxs = [];
  for (let i = 0; i < n; i += stepX) idxs.push(i);
  if (idxs[idxs.length - 1] !== n - 1) idxs.push(n - 1);
  // 同一分钟跑了两轮时，分钟级标签会重复，退回带秒的写法
  const shortLabels = idxs.map(i => trendAt(series[i]));
  const needSec = new Set(shortLabels).size !== shortLabels.length;
  const xlab = idxs.map((i, k) => {
    const anchor = i === 0 ? 'start' : (i === n - 1 ? 'end' : 'middle');
    const label = needSec ? (series[i].at || '').replace('T', ' ').slice(5, 19) : shortLabels[k];
    return `<text x="${X(i).toFixed(1)}" y="${H - 10}" fill="#8b949e" font-size="11"
              text-anchor="${anchor}">${esc(label)}</text>`;
  }).join('');

  const dots = n > 40 ? '' : pts.map((p, i) =>
    `<circle cx="${X(i).toFixed(1)}" cy="${Y(p.value).toFixed(1)}" r="3"
       fill="${metric.color}" stroke="#161b22" stroke-width="1.5"/>`).join('');

  el.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" class="trend-svg" preserveAspectRatio="xMidYMid meet">
      <defs>
        <linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${metric.color}" stop-opacity=".26"/>
          <stop offset="100%" stop-color="${metric.color}" stop-opacity="0"/>
        </linearGradient>
      </defs>
      ${grid}${xlab}
      ${area ? `<path d="${area}" fill="url(#${gid})"/>` : ''}
      <path d="${line}" fill="none" stroke="${metric.color}" stroke-width="2"
            stroke-linejoin="round" stroke-linecap="round"/>
      ${dots}
      <g class="tt" style="display:none">
        <line class="vline" y1="${PT}" y2="${PT + ih}" stroke="#8b949e" stroke-width="1" stroke-dasharray="3 3"/>
        <circle class="hdot" r="4" fill="${metric.color}" stroke="#0d1117" stroke-width="2"/>
        <rect class="tt-rect" y="${PT + 6}" height="24" rx="4" fill="#1c2128" stroke="#30363d"/>
        <text class="tt-text" y="${PT + 22}" fill="#e6edf3" font-size="11"></text>
      </g>
    </svg>`;

  // 悬停读数：用 SVG 坐标定位，缩放后不会跑偏
  const svg = el.querySelector('svg');
  const tip = svg.querySelector('.tt');
  const vline = svg.querySelector('.vline');
  const hdot = svg.querySelector('.hdot');
  const trect = svg.querySelector('.tt-rect');
  const ttxt = svg.querySelector('.tt-text');
  svg.addEventListener('mousemove', e => {
    const r = svg.getBoundingClientRect();
    const mx = (e.clientX - r.left) / r.width * W;
    let i = n === 1 ? 0 : Math.round((mx - PL) / iw * (n - 1));
    i = Math.max(0, Math.min(n - 1, i));
    const px = X(i), py = Y(pts[i].value);
    vline.setAttribute('x1', px); vline.setAttribute('x2', px);
    hdot.setAttribute('cx', px); hdot.setAttribute('cy', py);
    const text = `${trendAt(series[i])}  ${metric.label} ${pts[i].value}${metric.unit || ''}`;
    ttxt.textContent = text;
    const w = text.length * 7.4 + 16;
    const bx = px + 12 + w > W - PR ? px - 12 - w : px + 12;
    trect.setAttribute('x', bx); trect.setAttribute('width', w);
    ttxt.setAttribute('x', bx + 8);
    tip.style.display = '';
  });
  svg.addEventListener('mouseleave', () => { tip.style.display = 'none'; });
}

// 每轮增减：最近 12 轮的「新增 / 消失 / 属性变化」分组柱状图
function deltaChart(el, series) {
  const rows = series.slice(-12);
  el.innerHTML = '';
  if (!rows.length) { el.innerHTML = '<div class="muted small">暂无轮次</div>'; return; }
  const hasDelta = rows.some(r => r.new || r.gone || r.changed);
  // 一张全 0 的坐标图没有信息量，直接给结论
  if (!hasDelta) {
    el.innerHTML = '<div class="trend-flat">最近 ' + rows.length
      + ' 轮范围和结果都一致：没有新增、消失或属性变化。</div>';
    return;
  }
  const W = 560, H = 240, PL = 34, PR = 10, PT = 12, PB = 30;
  const iw = W - PL - PR, ih = H - PT - PB;
  const max = niceMax(Math.max(1, ...rows.flatMap(r => [r.new, r.gone, r.changed])));
  const slot = iw / rows.length;
  const bw = Math.max(4, Math.min(14, slot / 4.2));
  const gaps = [-bw * 1.15, 0, bw * 1.15];
  const keys = ['new', 'gone', 'chg'];

  let body = '';
  rows.forEach((r, i) => {
    const cx = PL + slot * (i + 0.5);
    keys.forEach((k, j) => {
      const v = r[k] || 0;
      if (!v) return;
      const h = Math.max(2, ih * v / max);
      body += `<rect x="${(cx + gaps[j] - bw / 2).toFixed(1)}" y="${(PT + ih - h).toFixed(1)}"
                 width="${bw.toFixed(1)}" height="${h.toFixed(1)}" rx="2"
                 fill="${TREND_DELTA_COLORS[k]}"><title>${esc(trendAt(r))} ${['新增', '消失', '属性变化'][j]} ${v}</title></rect>`;
    });
  });
  let grid = '';
  for (let k = 0; k <= 3; k++) {
    const y = PT + ih - ih * k / 3;
    grid += `<line x1="${PL - 6}" y1="${y.toFixed(1)}" x2="${W - PR}" y2="${y.toFixed(1)}"
              stroke="#30363d" stroke-width="1"${k ? ' stroke-dasharray="3 4"' : ''}/>`
      + `<text x="${PL - 10}" y="${(y + 3.5).toFixed(1)}" fill="#8b949e" font-size="10"
              text-anchor="end">${Math.round(max * k / 3)}</text>`;
  }
  const stepX = rows.length <= 6 ? 1 : 2;
  let xlab = '';
  rows.forEach((r, i) => {
    if (i % stepX) return;
    xlab += `<text x="${(PL + slot * (i + 0.5)).toFixed(1)}" y="${H - 9}" fill="#8b949e"
              font-size="10" text-anchor="middle">${esc(trendAt(r))}</text>`;
  });
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" class="trend-svg">${grid}${body}${xlab}</svg>`;
}

function renderTrendKpis(series) {
  const last = series[series.length - 1] || {};
  const prev = series.length > 1 ? series[series.length - 2] : null;
  $('trendKpis').innerHTML = TREND_METRICS.map(m => {
    const v = Number(last[m.key] || 0);
    const d = prev ? v - Number(prev[m.key] || 0) : null;
    return `<div class="kpi">
      <div class="kpi-t">${m.label}</div>
      <div class="kpi-n" style="color:${m.color}">${v}<span class="kpi-u">${m.unit}</span></div>
      <div class="kpi-s">${prev ? `较上一轮 ${d ? trendChg(d) : '±0'}` : '首轮数据'}</div>
    </div>`;
  }).join('');
}

function renderTrendTabs() {
  $('trendTabs').innerHTML = TREND_METRICS.map(m =>
    `<button class="ttab ${state.trend.metric === m.key ? 'active' : ''}" data-metric="${m.key}">
       <i class="ttab-dot" style="background:${m.color}"></i>${m.label}
     </button>`).join('');
}

function renderTrendChart() {
  const m = TREND_METRICS.find(x => x.key === state.trend.metric) || TREND_METRICS[0];
  lineChart($('trendChart'), state.trend.series, m);
  renderTrendTabs();
  renderTrendNote();
}

function renderTrendNote() {
  const box = $('trendChartNote');
  const series = state.trend.series || [];
  const notes = [];
  if (series.length === 1) notes.push('这个计划目前只跑了一轮，等下一轮结束后就能看到走势。');
  if (state.trend.metric === 'cve') {
    notes.push('CVE 数按当前情报库回溯计算到每一轮，不代表那一轮当时已披露的漏洞数量。');
  }
  if (state.trend.scopeChanges.length) {
    const at = series.filter(s => s.scope_changed).map(s => trendAt(s)).slice(-4);
    notes.push(`计划的目标或端口集在 ${at.join('、')} 这几轮变过，跨过这些点的折线不能直接比较。`);
  }
  box.hidden = !notes.length;
  box.innerHTML = notes.map(n => `· ${esc(n)}`).join('<br>');
}

function renderTrendTop(list) {
  const box = $('trendTop');
  if (!list.length) { box.innerHTML = '<div class="muted small">暂无数据</div>'; return; }
  const max = Math.max(...list.map(x => x.count), 1);
  box.innerHTML = list.map((x, i) => `
    <div class="bar-row wide">
      <div class="bar-label" title="${esc(x.name)}">${esc(x.name)}</div>
      <div class="bar-track"><div class="bar-fill ${i % 2 ? 'alt' : ''}"
        style="width:${Math.max(3, x.count / max * 100)}%"></div></div>
      <div class="bar-num">${x.count}${x.delta ? `<span class="bar-delta ${x.delta > 0 ? 'up' : 'down'}">${x.delta > 0 ? '+' : ''}${x.delta}</span>` : ''}</div>
    </div>`).join('');
}

function renderTrendTable(series) {
  $('trendRows').innerHTML = series.slice().reverse().map(r => `
    <tr class="${r.scope_changed ? 'scope-changed' : ''}" title="${r.scope_changed ? '这一轮的范围与上一轮不同' : ''}">
      <td class="muted small">${esc(trendFullAt(r))}
        ${r.scope_changed ? '<span class="tag orange">范围变更</span>' : ''}</td>
      <td>${r.hosts}</td>
      <td>${r.services}</td>
      <td>${r.web}</td>
      <td>${r.cve}</td>
      <td>${r.new ? `<span class="trend-chg up">+${r.new}</span>` : '0'}</td>
      <td>${r.gone ? `<span class="trend-chg down">-${r.gone}</span>` : '0'}</td>
      <td>${r.changed ? `<span class="trend-chg ${r.changed > 0 ? 'up' : 'down'}">${r.changed}</span>` : '0'}</td>
    </tr>`).join('');
}

async function loadTrend() {
  const q = [];
  if (state.trend.scheduleId) q.push('schedule_id=' + state.trend.scheduleId);
  if (state.trend.scanId) q.push('scan_id=' + state.trend.scanId);
  try {
    const d = await api('/api/trend' + (q.length ? '?' + q.join('&') : ''));
    state.trend.ready = !!d.ready;
    state.trend.schedules = d.schedules || [];
    if (!d.ready) {
      $('trendSchedule').innerHTML = '';
      $('trendEmptyWrap').hidden = false;
      $('trendBody').hidden = true;
      $('trendEmpty').hidden = false;
      $('trendEmpty').textContent = d.message || '暂无可用的定时任务';
      return;
    }

    const sc = d.schedule || {};
    state.trend.scheduleId = sc.id || null;
    state.trend.scanId = null;
    $('trendSchedule').innerHTML = state.trend.schedules.map(s =>
      `<option value="${s.id}">${esc(s.name)} · ${s.rounds} 轮${s.enabled ? '' : '（已停用）'}</option>`
    ).join('');
    $('trendSchedule').value = String(sc.id);

    const targets = (sc.targets || '').replace(/\s+/g, ' ');
    const latestPortSpec = ((d.rounds || []).slice(-1)[0] || {}).port_spec || '';
    $('trendSub').textContent = [
      targets.length > 48 ? targets.slice(0, 48) + '…' : targets,
      latestPortSpec ? `端口集 ${latestPortSpec}` : '',
      `${(d.rounds || []).length} 轮`,
      sc.last_at ? `最近 ${trendFullAt({ at: sc.last_at })}` : '还没有轮次',
    ].filter(Boolean).join(' · ');

    const series = d.rounds || [];
    if (!series.length) {
      $('trendEmptyWrap').hidden = false;
      $('trendBody').hidden = true;
      $('trendEmpty').hidden = false;
      $('trendEmpty').textContent = d.message || '这个计划还没有跑完一轮';
      return;
    }

    $('trendEmptyWrap').hidden = true;
    $('trendBody').hidden = false;
    state.trend.series = series;
    state.trend.scopeChanges = d.scope_changes || [];
    // 换计划后指标保持当前选择，只在指标不存在时回落到第一个
    renderTrendKpis(series);
    renderTrendChart();
    renderTrendTop(d.service_top || []);
    deltaChart($('trendDelta'), series);
    renderTrendTable(series);
    $('trendTopHint').textContent = `最新一轮 · ${trendAt(series[series.length - 1])}`;
    $('trendTableHint').textContent = `共 ${series.length} 轮（新的在上）`;
  } catch (e) {
    $('trendEmptyWrap').hidden = false;
    $('trendBody').hidden = true;
    $('trendEmpty').hidden = false;
    $('trendEmpty').textContent = '加载失败：' + e.message;
  }
}

// 扫描历史里点「趋势」：只带这一轮，后端会反查它属于哪个定时计划
document.addEventListener('click', e => {
  const btn = e.target.closest('[data-chg]');
  if (!btn) return;
  const id = Number(btn.dataset.chg);
  if (!id) return;
  state.trend.scheduleId = null;
  state.trend.scanId = id;
  showPane('paneTrend');
});

$('trendReload').onclick = () => loadTrend();
$('trendSchedule').onchange = () => {
  state.trend.scheduleId = Number($('trendSchedule').value) || null;
  state.trend.scanId = null;
  loadTrend();
};
$('trendTabs').onclick = e => {
  const btn = e.target.closest('[data-metric]');
  if (!btn || btn.dataset.metric === state.trend.metric) return;
  state.trend.metric = btn.dataset.metric;
  renderTrendChart();
};

// ---------- 指纹库 ----------
const FP_TAB_HEAD = {
  http: ['名称', '分类', '匹配条件', '版本正则', '操作'],
  service: ['名称', '分类', '端口', 'Banner 规则', '操作'],
  port: ['端口', '服务', '名称', '分类'],
  profile: ['预设', '说明', '端口数', '端口预览'],
};

function fpSplit(v) {
  return String(v || '').split(/[,，\n]/).map(x => x.trim()).filter(Boolean);
}

function fpMatchText(match) {
  const label = {
    body_any: '响应体', body_all: '响应体(全部)', title_any: '标题',
    header_any: '响应头', cookie_any: 'Cookie', favicon_hash_any: 'favicon',
  };
  return Object.entries(match || {}).flatMap(([k, vals]) => {
    if (!Array.isArray(vals) || !vals.length) return [];
    const shown = vals.slice(0, 3).join(' / ') + (vals.length > 3 ? ' …' : '');
    return [`${label[k] || k}: ${shown}`];
  }).join('；');
}

function fpDelBtn(d, kind, ruleId) {
  const fid = (d.customMap || {})[`${kind}:${ruleId}`];
  return fid
    ? `<button class="linkbtn danger" data-del="${fid}" data-write>删除</button>`
    : '<span class="muted small">内置</span>';
}

function fpSourceTag(row) {
  return row.source === 'custom' ? '<span class="tag green">自定义</span>' : '';
}

function fpFilter(list, fields) {
  const q = state.fp.q;
  if (!q) return list;
  return list.filter(item => fields.map(f => item[f] == null ? '' : String(item[f]))
    .join(' ').toLowerCase().includes(q));
}

function fpRows(d) {
  const tab = state.fp.tab;
  if (tab === 'http') {
    return fpFilter(d.http, ['id', 'name', 'category', 'version_regex'])
      .filter(r => !state.fp.q || JSON.stringify(r.match || {}).toLowerCase().includes(state.fp.q));
  }
  if (tab === 'service') {
    return fpFilter(d.services, ['id', 'name', 'product', 'category', 'banner_regex'])
      .filter(r => !state.fp.q || JSON.stringify(r.banner_contains || []).toLowerCase().includes(state.fp.q));
  }
  if (tab === 'port') return fpFilter(d.ports, ['port', 'service', 'name', 'category']);
  return fpFilter(d.profiles, ['id', 'name', 'description']);
}

function fpRowHtml(r) {
  const tab = state.fp.tab, d = state.fp.data;
  if (tab === 'http') {
    return `<tr>
      <td><strong>${esc(r.name)}</strong><div class="muted small mono">${esc(r.id)}</div></td>
      <td>${r.category ? `<span class="tag">${esc(r.category)}</span>` : ''}${fpSourceTag(r)}</td>
      <td class="fp-match">${esc(fpMatchText(r.match)) || '<span class="muted">-</span>'}</td>
      <td class="muted small">${r.version_regex ? `<code>${esc(r.version_regex)}</code>` : '-'}</td>
      <td>${fpDelBtn(d, 'http', r.id)}</td>
    </tr>`;
  }
  if (tab === 'service') {
    const rule = [r.banner_regex ? `正则 ${r.banner_regex}` : '',
                  (r.banner_contains || []).length ? `包含 ${r.banner_contains.join(' / ')}` : '']
      .filter(Boolean).join('；');
    return `<tr>
      <td><strong>${esc(r.name)}</strong><div class="muted small mono">${esc(r.id)}</div></td>
      <td>${r.category ? `<span class="tag">${esc(r.category)}</span>` : ''}${fpSourceTag(r)}</td>
      <td class="muted small">${(r.ports || []).join(', ') || '任意'}</td>
      <td class="fp-match">${esc(rule) || '-'}</td>
      <td>${fpDelBtn(d, 'service', r.id)}</td>
    </tr>`;
  }
  if (tab === 'port') {
    return `<tr>
      <td class="port-cell">${r.port}</td>
      <td>${esc(r.service || '-')}</td>
      <td>${esc(r.name || '-')}</td>
      <td>${r.category ? `<span class="tag">${esc(r.category)}</span>` : '-'}</td>
    </tr>`;
  }
  return `<tr>
    <td><strong>${esc(r.name)}</strong><div class="muted small mono">${esc(r.id)}</div></td>
    <td class="muted small">${esc(r.description || '-')}</td>
    <td>${r.count}${r.caution ? ' <span class="tag orange">高风险</span>' : ''}</td>
    <td class="muted small mono">${esc((r.preview || []).join(', '))}${r.count > (r.preview || []).length ? ' …' : ''}</td>
  </tr>`;
}

function renderFpTable() {
  const d = state.fp.data;
  if (!d) return;
  const head = FP_TAB_HEAD[state.fp.tab] || [];
  $('fpHead').innerHTML = '<tr>' + head.map(h => `<th>${h}</th>`).join('') + '</tr>';
  const rows = fpRows(d);
  $('fpBody').innerHTML = rows.length
    ? rows.map(fpRowHtml).join('')
    : `<tr><td colspan="${head.length}" class="empty">没有匹配的规则</td></tr>`;
  $('fpFoot').textContent = `显示 ${rows.length} 条 · 自定义规则 ${d.counts.custom} 条，其余为内置（只读）`;
}

function renderFpKpis(c) {
  const cards = [
    ['Web 指纹', c.http, '页面 / 响应头 / Cookie / favicon', ''],
    ['服务指纹', c.service, 'Banner 正则与关键字', ''],
    ['端口映射', c.ports, '端口 → 服务名与分类', ''],
    ['自定义规则', c.custom, '手动添加，可随时删除', 'orange'],
  ];
  $('fpKpis').innerHTML = cards.map(([t, n, s, cls]) => `
    <div class="kpi">
      <div class="kpi-t">${t}</div>
      <div class="kpi-n ${cls}">${n}</div>
      <div class="kpi-s">${s}</div>
    </div>`).join('');
}

async function loadFingerprints() {
  try {
    const d = await api('/api/fingerprints');
    d.customMap = {};
    (d.custom || []).forEach(c => { d.customMap[`${c.kind}:${c.rule_id}`] = c.id; });
    state.fp.data = d;
    $('fpSub').textContent = `识别规则 ${d.counts.http} 条 Web · ${d.counts.service} 条服务 · `
      + `${d.counts.ports} 条端口映射 · ${d.counts.custom} 条自定义（保存后下一轮扫描生效）`;
    $('fpCntHttp').textContent = d.counts.http;
    $('fpCntSvc').textContent = d.counts.service;
    $('fpCntPort').textContent = d.counts.ports;
    $('fpCntProf').textContent = d.counts.profiles;
    renderFpKpis(d.counts);
    renderFpTable();
  } catch (e) {
    $('fpFoot').textContent = '加载失败：' + e.message;
  }
}

$('fpAddToggle').onclick = () => {
  const box = $('fpForm');
  box.hidden = !box.hidden;
  $('fpError').textContent = '';
  if (!box.hidden) $('fpRuleId').focus();
};
$('fpCancel').onclick = () => { $('fpForm').hidden = true; };
$('fpKind').onchange = () => {
  const http = $('fpKind').value === 'http';
  $('fpHttpFields').hidden = !http;
  $('fpSvcFields').hidden = http;
};
$('fpTabs').onclick = e => {
  const btn = e.target.closest('[data-tab]');
  if (!btn) return;
  state.fp.tab = btn.dataset.tab;
  document.querySelectorAll('#fpTabs .ttab').forEach(x =>
    x.classList.toggle('active', x === btn));
  renderFpTable();
};
$('fpSearch').oninput = () => {
  state.fp.q = $('fpSearch').value.trim().toLowerCase();
  renderFpTable();
};
$('fpReload').onclick = () => loadFingerprints();
$('fpSave').onclick = async () => {
  const kind = $('fpKind').value;
  const payload = {
    kind,
    rule_id: $('fpRuleId').value.trim(),
    name: $('fpName').value.trim(),
    category: $('fpCategory').value.trim(),
  };
  if (kind === 'http') {
    payload.body_any = fpSplit($('fpMatchBody').value);
    payload.title_any = fpSplit($('fpMatchTitle').value);
    payload.header_any = fpSplit($('fpMatchHeader').value);
    payload.cookie_any = fpSplit($('fpMatchCookie').value);
    payload.version_regex = $('fpVersionRegex').value.trim();
  } else {
    payload.ports = fpSplit($('fpPorts').value);
    payload.banner_regex = $('fpBannerRegex').value.trim();
    payload.banner_contains = fpSplit($('fpBannerContains').value);
  }
  $('fpSave').disabled = true;
  try {
    await api('/api/fingerprints', { method: 'POST', body: payload });
    $('fpForm').hidden = true;
    $('fpError').textContent = '';
    await loadFingerprints();
    $('fpFoot').textContent = `已保存「${payload.name}」并生效，下一轮扫描就会用上`;
  } catch (e) {
    $('fpError').textContent = '保存失败：' + e.message;
  } finally {
    $('fpSave').disabled = false;
  }
};
$('fpBody').onclick = async e => {
  const btn = e.target.closest('[data-del]');
  if (!btn) return;
  if (!confirm('删除这条自定义指纹？删除后下一轮扫描不再使用它。')) return;
  try {
    await api('/api/fingerprints/' + btn.dataset.del, { method: 'DELETE' });
    await loadFingerprints();
    $('fpFoot').textContent = '已删除，下一轮扫描生效';
  } catch (err) {
    $('fpFoot').textContent = '删除失败：' + err.message;
  }
};

// ---------- 漏洞自查 ----------
function renderCveCards(sm) {
  const sev = sm.by_severity || {};
  const cards = [
    ['crit', sev.critical || 0, '严重'],
    ['high', sev.high || 0, '高危'],
    ['', sev.medium || 0, '中危'],
    ['', sm.assets || 0, '受影响服务'],
    ['kev', sm.kev || 0, '在野利用 KEV']
  ];
  $('cveCards').innerHTML = cards.map(([cls, n, t]) =>
    `<div class="dstat ${cls}"><div class="n">${n}</div><div class="t">${t}</div></div>`).join('');
}

function cveNote(text, warn) {
  const box = $('cveNote');
  if (!text) { box.hidden = true; return; }
  box.hidden = false;
  box.className = 'hint-box' + (warn ? ' warn' : '');
  box.innerHTML = text;
}

// ---------- 受影响资产：固定列宽 + 「+N 更多」弹窗 ----------
const TARGET_SHOW = 2;   // 表格里一行最多摆几个 IP

// 把 ip:port 列表按 IP 归并，避免同机多端口把格子撑爆
function groupTargets(list) {
  const map = new Map();
  (list || []).forEach(t => {
    const s = String(t || '').trim();
    if (!s) return;
    const i = s.lastIndexOf(':');
    const ip = i > 0 ? s.slice(0, i) : s;
    const port = i > 0 ? s.slice(i + 1) : '';
    if (!map.has(ip)) map.set(ip, []);
    if (port && !map.get(ip).includes(port)) map.get(ip).push(port);
  });
  return [...map.entries()]
    .map(([ip, ports]) => ({
      ip,
      ports: ports.sort((a, b) => (Number(a) - Number(b)) || a.localeCompare(b))
    }))
    .sort((a, b) => ipSortKey(a.ip).localeCompare(ipSortKey(b.ip)));
}

// IP 按数值排序（192.168.1.9 排在 192.168.1.13 前面），非 IP 形式退化成字符串比较
function ipSortKey(ip) {
  return String(ip).split(/[.:]/).map(p => (/^\d+$/.test(p) ? p.padStart(5, '0') : p)).join('.');
}

function targetCell(r) {
  const groups = groupTargets(r.targets);
  if (!groups.length) {
    return r.assets
      ? `<span class="muted small">${esc(r.assets)} 个服务</span>`
      : '<span class="muted">-</span>';
  }
  const shown = groups.slice(0, TARGET_SHOW);
  const rest = groups.length - shown.length;
  const chips = shown.map(g => {
    const tip = g.ip + (g.ports.length ? ' · 端口 ' + g.ports.join(', ') : '');
    return `<button type="button" class="target-chip" data-cve="${esc(r.cve_id)}" title="${esc(tip)}">${esc(g.ip)}</button>`;
  }).join('');
  const more = rest > 0
    ? `<button type="button" class="target-more" data-cve="${esc(r.cve_id)}" title="查看全部 ${groups.length} 个 IP">+${rest} 更多</button>`
    : '';
  return `<div class="target-cell">${chips}${more}</div>`;
}

function copyText(text) {
  // 内网多为 http，navigator.clipboard 在非安全上下文不可用，回退到 execCommand
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;top:-1000px;opacity:0';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); } catch (e) { /* 忽略 */ }
  ta.remove();
  return Promise.resolve();
}

function renderTargetRows(groups, keyword) {
  const kw = (keyword || '').trim().toLowerCase();
  const hit = kw
    ? groups.filter(g => g.ip.toLowerCase().includes(kw) || g.ports.some(p => p.includes(kw)))
    : groups;
  if (!hit.length) {
    return '<div class="target-empty muted small">没有匹配的 IP 或端口</div>';
  }
  return hit.map(g => `
    <div class="target-row">
      <span class="target-row-ip">${esc(g.ip)}</span>
      <span class="target-row-ports">${g.ports.length
        ? g.ports.map(p => `<span class="port-chip">:${esc(p)}</span>`).join('')
        : '<span class="muted small">端口未知</span>'}</span>
    </div>`).join('');
}

function openTargetModal(cveId) {
  const r = state.cve.byId[cveId];
  if (!r) return;
  const groups = groupTargets(r.targets);
  const svc = groups.reduce((n, g) => n + Math.max(1, g.ports.length), 0);
  state.cve.modalId = cveId;
  state.cve.modalGroups = groups;
  $('targetTitle').textContent = cveId;
  $('targetSub').innerHTML =
    `${esc(r.product || '未知产品')}${r.version ? ' ' + esc(r.version) : ''} · ` +
    `${groups.length} 个 IP / ${svc} 个服务` +
    (r.severity ? ` · <span class="sev ${esc(r.severity)}">${esc(r.severity)}</span>` : '');
  const many = groups.length > 6;
  $('targetSearchWrap').hidden = !many;
  $('targetSearch').value = '';
  $('targetBody').innerHTML = renderTargetRows(groups, '');
  $('targetFootInfo').textContent = `共 ${groups.length} 个 IP / ${svc} 个服务` +
    (r.kev ? ' · 在野利用 KEV' : '');
  $('targetCopy').textContent = '复制 IP 列表';
  $('targetCopy').disabled = !groups.length;
  $('targetModal').hidden = false;
}

function closeTargetModal() {
  $('targetModal').hidden = true;
  state.cve.modalId = null;
}

$('targetClose').onclick = closeTargetModal;
$('targetDone').onclick = closeTargetModal;
$('targetModal').addEventListener('click', (e) => {
  if (e.target === $('targetModal')) closeTargetModal();   // 点遮罩关闭
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !$('targetModal').hidden) closeTargetModal();
});
$('targetSearch').addEventListener('input', () => {
  $('targetBody').innerHTML = renderTargetRows(state.cve.modalGroups, $('targetSearch').value);
});
$('targetCopy').onclick = async () => {
  const gs = state.cve.modalGroups;
  const lines = [];
  gs.forEach(g => {
    if (g.ports.length) g.ports.forEach(p => lines.push(`${g.ip}:${p}`));
    else lines.push(g.ip);
  });
  await copyText(lines.join('\n'));
  $('targetCopy').textContent = '已复制 ' + lines.length + ' 条';
  setTimeout(() => { $('targetCopy').textContent = '复制 IP 列表'; }, 1600);
};

async function loadCve() {
  const params = new URLSearchParams();
  const sev = $('cveSeverity').value;
  if (sev) params.set('severity', sev);
  if ($('cveKev').checked) params.set('kev', 'true');
  if ($('cveWild').checked) params.set('wild', 'true');
  const q = $('cveQ').value.trim();
  if (q) params.set('q', q);
  params.set('limit', state.cve.pageSize);
  params.set('offset', (state.cve.page - 1) * state.cve.pageSize);
  try {
    const data = await api('/api/cve/findings?' + params.toString());
    state.cve.total = data.total;
    renderCveCards(data.summary);
    const pages = Math.max(1, Math.ceil(data.total / state.cve.pageSize));
    $('cvePageInfo').textContent = `第 ${state.cve.page} / ${pages} 页 · 共 ${data.total} 个 CVE`;
    state.cve.byId = {};
    data.rows.forEach(r => { state.cve.byId[r.cve_id] = r; });
    $('cveRows').innerHTML = data.rows.length ? data.rows.map(r => `
      <tr>
        <td><span class="cve-id">${esc(r.cve_id)}</span>
          ${r.kev ? '<span class="kev-chip">KEV</span>' : ''}</td>
        <td><span class="sev ${esc(r.severity || 'unknown')}">${esc(r.severity || 'unknown')}</span>
          ${r.cvss ? `<div class="muted small">CVSS ${r.cvss}</div>` : ''}</td>
        <td>${esc(r.product || '-')}<div class="muted small">${esc(r.version || '')}</div></td>
        <td class="cve-desc">${esc(r.summary || '')}</td>
        <td class="cve-targets">${targetCell(r)}</td>
        <td class="muted small">${r.epss != null ? (r.epss * 100).toFixed(1) + '%' : '-'}</td>
      </tr>`).join('')
      : '<tr><td colspan="6" class="empty">还没有结论：点右上角「关联 CVE 情报」跑一轮</td></tr>';

    const sm = data.summary;
    if (!sm.cves) {
      cveNote($('cveWild').checked ? '' : '当前没有高危结论。');
    }
  } catch (e) {
    $('cveRows').innerHTML = `<tr><td colspan="6" class="empty">加载失败：${esc(e.message)}</td></tr>`;
  }
}

async function loadCveMeta() {
  try {
    const m = await api('/api/cve/meta');
    state.cve.meta = m;
    const key = m.nvd_api_key ? 'NVD key 已配置' : 'NVD 无 key（限速 5 次/30 秒）';
    let src = 'NVD + KEV + EPSS';
    if (m.enrichment) {
      const on = [];
      if (m.enrichment.github) on.push('GHSA');
      if (m.enrichment.osv) on.push('OSV');
      on.push('PoC');
      src = on.join(' + ');
    }
    $('cveInfo').textContent = `${key} · 情报源：${src} · KEV 库 ${m.kev.count} 条` +
      (m.summary.last_checked ? ` · 上次自查 ${m.summary.last_checked.replace('T', ' ')}` : '');
    renderUnmapped(m.unmapped);
  } catch (e) { /* 忽略 */ }
}

// 未映射产品：不静默跳过，列出来让人确认（确认后写进 cpe_map.yaml 永久生效）
function renderUnmapped(u) {
  const box = $('cveUnmapped');
  if (!box) return;
  const items = (u && u.items) || [];
  if (!items.length) { box.hidden = true; box.innerHTML = ''; return; }
  const rows = items.slice(0, 12).map(it => {
    const cand = (it.candidates || [])
      .map(c => `${esc(c[0])} <span class="muted">(${c[1]}分/${c[2]}条)</span>`)
      .join('、') || '<span class="muted">NVD 无候选</span>';
    return `<li><b>${esc(it.product)}</b> — ${cand}</li>`;
  }).join('');
  box.hidden = false;
  box.innerHTML =
    `<div class="unmapped-head">${items.length} 个产品未能确定 CPE 映射，本轮已跳过情报关联` +
    `<span class="muted small">${u.generated_at ? ' · ' + esc(u.generated_at.replace('T', ' ')) : ''}</span></div>` +
    `<ul class="unmapped-list">${rows}</ul>` +
    (items.length > 12 ? `<div class="muted small">另有 ${items.length - 12} 个未显示</div>` : '') +
    `<div class="muted small">括号内是 NVD 候选与命中条数。确认后写进 <code>fingerprints/cpe_map.yaml</code> 即可永久生效。</div>`;
}

async function pollCve() {
  try {
    const s = await api('/api/cve/status');
    const pct = s.pct != null ? s.pct : 0;
    $('cveProgressFill').style.width = pct + '%';
    $('cveProgressPct').textContent = (s.stage === 'done' ? 100 : pct) + '%';
    $('cveProgressMsg').textContent = s.message || (s.running ? '处理中…' : '');
    if (s.running) return;

    if (state.cve.pollTimer) { clearInterval(state.cve.pollTimer); state.cve.pollTimer = null; }
    $('cveRun').disabled = false;

    const last = s.last || {};
    if (s.stage === 'error' || last.ok === false) {
      cveNote('关联失败：' + esc(last.message || s.message || '未知错误'), true);
    } else if (last.ok) {
      const parts = [`命中 ${last.cves} 个 CVE / ${last.assets} 个服务`,
                     `NVD 请求 ${last.nvd_requests} 次`];
      if (last.kev) parts.push(`其中在野利用 ${last.kev} 条`);
      if (last.skipped && last.skipped.length) {
        parts.push(`未关联：${last.skipped.slice(0, 5).join('、')}${last.skipped.length > 5 ? ' 等' : ''}`);
      }
      if (last.failed && last.failed.length) parts.push(`失败 ${last.failed.length} 项`);
      if (last.wildcard) parts.push(`${last.wildcard} 条为「全版本」结论（默认隐藏）`);
      cveNote(parts.join(' · '), false);
      await loadCve();
      await loadOverview();
      loadCveMeta();
    }
  } catch (e) {
    $('cveProgressMsg').textContent = '获取进度失败：' + e.message;
  }
}

$('cveRun').onclick = async () => {
  $('cveRun').disabled = true;
  $('cveProgress').hidden = false;
  $('cveProgressFill').style.width = '0%';
  $('cveProgressPct').textContent = '0%';
  $('cveProgressMsg').textContent = '准备中';
  cveNote('');
  try {
    await api('/api/cve/refresh', { method: 'POST' });
  } catch (e) {
    $('cveRun').disabled = false;
    cveNote('无法启动：' + esc(e.message), true);
    return;
  }
  if (state.cve.pollTimer) clearInterval(state.cve.pollTimer);
  state.cve.pollTimer = setInterval(pollCve, 1500);
  await pollCve();
};

['cveSeverity', 'cveKev', 'cveWild'].forEach(id => {
  $(id).addEventListener('change', () => { state.cve.page = 1; loadCve(); });
});
// 受影响资产：点 IP 或「+N 更多」都打开完整清单
$('cveRows').addEventListener('click', (e) => {
  const btn = e.target.closest('.target-chip, .target-more');
  if (!btn || !btn.dataset.cve) return;
  openTargetModal(btn.dataset.cve);
});
$('cveQ').addEventListener('input', () => { state.cve.page = 1; loadCve(); });
$('cvePrev').onclick = () => { if (state.cve.page > 1) { state.cve.page--; loadCve(); } };
$('cveNext').onclick = () => {
  if (state.cve.page * state.cve.pageSize < state.cve.total) { state.cve.page++; loadCve(); }
};

// ---------- 定时任务（扫描模板 + 排期） ----------
function schedFreqPayload() {
  const mode = $('schedMode').value;
  let interval = 360;
  if (mode === 'interval') {
    const v = Math.max(1, Number($('schedIntervalValue').value) || 1);
    interval = v * Number($('schedIntervalUnit').value || 60);
  }
  return {
    mode,
    at_time: $('schedAtTime').value || '02:00',
    weekdays: state.sched.weekdays.join(','),
    interval_minutes: interval
  };
}

function syncFreqUI() {
  const mode = $('schedMode').value;
  $('freqAtTime').hidden = mode === 'interval';
  $('freqInterval').hidden = mode !== 'interval';
  $('weekdayPicker').hidden = mode !== 'weekly';
}

function renderWeekdays() {
  document.querySelectorAll('#weekdayPicker .wd').forEach(b => {
    b.classList.toggle('on', state.sched.weekdays.includes(Number(b.dataset.day)));
  });
}

async function refreshSchedPreview() {
  try {
    const d = await api('/api/schedules/preview', { method: 'POST', body: schedFreqPayload() });
    if (d.error) { $('schedPreview').textContent = d.error; return; }
    const at = (d.next_run_at || '').replace('T', ' ').slice(0, 16);
    $('schedPreview').textContent = `${d.freq_text} · 下次 ${at}（${d.next_in}）`;
  } catch (e) {
    $('schedPreview').textContent = '';
  }
}

function schedulePreviewRefresh() {
  if (state.sched.previewTimer) clearTimeout(state.sched.previewTimer);
  state.sched.previewTimer = setTimeout(refreshSchedPreview, 250);
}

function resetSchedForm() {
  state.sched.editing = null;
  state.sched.weekdays = [1, 2, 3, 4, 5];
  $('schedFormTitle').textContent = '新建计划';
  $('schedFormHint').textContent = '';
  $('schedName').value = '';
  $('schedTargets').value = '';
  $('schedPortProfile').value = state.profiles[0] ? state.profiles[0].id : 'common';
  $('schedConcurrency').value = 250;
  $('schedMode').value = 'daily';
  $('schedAtTime').value = '02:00';
  $('schedIntervalValue').value = 6;
  $('schedIntervalUnit').value = '60';
  $('schedAutoCve').checked = !!(state.meta && state.meta.scheduler && state.meta.scheduler.auto_cve_default);
  $('schedEnabled').checked = true;
  $('schedErr').textContent = '';
  renderWeekdays();
  syncFreqUI();
  refreshSchedPreview();
}

function openSchedForm(row) {
  $('schedFormPanel').hidden = false;
  if (!row) { resetSchedForm(); $('schedName').focus(); return; }

  state.sched.editing = row.id;
  state.sched.weekdays = (row.weekday_list && row.weekday_list.length) ? row.weekday_list.slice() : [1, 2, 3, 4, 5];
  $('schedFormTitle').textContent = `编辑计划 #${row.id}`;
  $('schedFormHint').textContent = row.freq_text || '';
  $('schedName').value = row.name || '';
  $('schedTargets').value = row.targets || '';
  $('schedConcurrency').value = row.concurrency || 250;
  $('schedMode').value = row.mode || 'daily';
  $('schedAtTime').value = row.at_time || '02:00';
  const minutes = Number(row.interval_minutes) || 360;
  if (minutes % 60 === 0) {
    $('schedIntervalValue').value = minutes / 60;
    $('schedIntervalUnit').value = '60';
  } else {
    $('schedIntervalValue').value = minutes;
    $('schedIntervalUnit').value = '1';
  }
  $('schedAutoCve').checked = !!row.auto_cve;
  $('schedEnabled').checked = !!row.enabled;

  // 计划的端口集可能是自定义表达式，需要临时补一个选项，否则下拉会把值吃掉
  const sel = $('schedPortProfile');
  const spec = row.port_spec || 'common';
  if (!state.profiles.some(p => p.id === spec)) {
    if (!sel.querySelector(`option[value="${CSS.escape(spec)}"]`)) {
      const opt = document.createElement('option');
      opt.value = spec;
      opt.textContent = `自定义 · ${spec}`;
      sel.appendChild(opt);
    }
  }
  sel.value = spec;
  $('schedErr').textContent = '';
  renderWeekdays();
  syncFreqUI();
  refreshSchedPreview();
  $('schedFormPanel').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

function schedTargetsHtml(raw) {
  // 逐个目标单独成块：IPv4/CIDR 不允许在中间断行（不然后台会显示成 192.168.1. + 44）
  const list = String(raw || '').split(/[,\s]+/).filter(Boolean);
  const shown = list.slice(0, 6).map(t => `<span class="tgt">${esc(t)}</span>`).join('');
  const more = list.length > 6 ? `<span class="tgt muted">等 ${list.length} 项</span>` : '';
  return shown + more;
}

function schedRowHtml(r) {
  const pill = r.enabled ? '<span class="pill on">启用</span>' : '<span class="pill off">停用</span>';
  const last = r.last_run_at
    ? `${esc((r.last_run_at || '').replace('T', ' ').slice(5, 16))} · ${esc(r.last_status || '')}`
      + `<div class="muted small">${esc(r.last_message || '')}</div>`
    : '<span class="muted small">尚未执行</span>';
  const next = r.enabled
    ? `<div class="next-run"><div class="rel">${esc(r.next_in || '')}</div>
         <div class="abs">${esc((r.next_run_at || '').replace('T', ' ').slice(0, 16))}</div></div>`
    : '<span class="muted small">未排期</span>';
  return `
    <tr class="${r.enabled ? '' : 'sched-off'}">
      <td>${pill}</td>
      <td>
        <div class="sched-name">${esc(r.name)}</div>
        <div class="sched-target">${schedTargetsHtml(r.targets)}</div>
        <div class="muted small">${r.host_count} 主机 × ${r.port_count} 端口</div>
      </td>
      <td class="muted small">${esc(r.port_spec)}</td>
      <td class="muted small">${esc(r.freq_text)}
        ${r.auto_cve ? '<div><span class="pill">含 CVE 关联</span></div>' : ''}</td>
      <td>${next}</td>
      <td class="last-run">${last}
        ${r.skip_count ? `<div class="muted small">跳过 ${r.skip_count} 次</div>` : ''}</td>
      <td>
        <div class="sched-actions">
          <button class="btn ghost" data-act="run" data-id="${r.id}" data-write title="立即执行一次（不改动既定排期）">运行</button>
          <button class="btn ghost" data-act="toggle" data-id="${r.id}" data-write>${r.enabled ? '停用' : '启用'}</button>
          <button class="btn ghost" data-act="edit" data-id="${r.id}" data-write>编辑</button>
          <button class="btn ghost" data-act="load" data-id="${r.id}" title="把目标与端口集载入「发起扫描」页">载入</button>
          <button class="btn ghost danger" data-act="del" data-id="${r.id}" data-write>删除</button>
        </div>
      </td>
    </tr>`;
}

async function loadSchedules() {
  try {
    const d = await api('/api/schedules');
    state.sched.rows = d.rows || [];
    state.sched.meta = d.scheduler || {};
    state.sched.serverTime = d.server_time;
    const active = state.sched.rows.filter(r => r.enabled).length;
    const badge = $('schedBadge');
    badge.hidden = !active;
    badge.textContent = active;

    const sc = state.sched.meta;
    const now = String(d.server_time || '').replace('T', ' ');
    $('schedInfo').textContent = sc.enabled === false
      ? '调度器已在配置中关闭（schedule.enabled），计划不会自动触发'
      : `调度器运行中 · 每 ${sc.tick_seconds} 秒检查一次 · 服务器时间 ${now}` +
        ` · 共 ${state.sched.rows.length} 个计划（启用 ${active}）`;

    $('schedRows').innerHTML = state.sched.rows.length
      ? state.sched.rows.map(schedRowHtml).join('')
      : '<tr><td colspan="7" class="empty">还没有计划：点右上角「新建计划」，把目标网段与端口集存下来</td></tr>';
  } catch (e) {
    $('schedRows').innerHTML = `<tr><td colspan="7" class="empty">加载失败：${esc(e.message)}</td></tr>`;
  }
}

async function saveSchedule() {
  const body = Object.assign({
    name: $('schedName').value.trim(),
    targets: $('schedTargets').value,
    ports: $('schedPortProfile').value,
    concurrency: Number($('schedConcurrency').value) || 250,
    auto_cve: $('schedAutoCve').checked,
    enabled: $('schedEnabled').checked
  }, schedFreqPayload());

  if (!body.name) { $('schedErr').textContent = '请填写计划名称'; return; }
  if (!body.targets.trim()) { $('schedErr').textContent = '请填写扫描目标'; return; }

  $('schedSave').disabled = true;
  $('schedErr').textContent = '';
  try {
    if (state.sched.editing) {
      await api(`/api/schedules/${state.sched.editing}`, { method: 'PUT', body });
    } else {
      await api('/api/schedules', { method: 'POST', body });
    }
    $('schedFormPanel').hidden = true;
    resetSchedForm();
    await loadSchedules();
    await loadOverview();
  } catch (e) {
    $('schedErr').textContent = e.message;
  } finally {
    $('schedSave').disabled = false;
  }
}

$('schedNew').onclick = () => openSchedForm(null);
$('schedCancel').onclick = () => { $('schedFormPanel').hidden = true; resetSchedForm(); };
$('schedSave').onclick = saveSchedule;
$('schedMode').onchange = () => { syncFreqUI(); schedulePreviewRefresh(); };
$('schedAtTime').oninput = schedulePreviewRefresh;
$('schedIntervalValue').oninput = schedulePreviewRefresh;
$('schedIntervalUnit').onchange = schedulePreviewRefresh;
document.querySelectorAll('#weekdayPicker .wd').forEach(btn => {
  btn.onclick = () => {
    const day = Number(btn.dataset.day);
    const list = state.sched.weekdays;
    const at = list.indexOf(day);
    if (at >= 0) {
      if (list.length === 1) return;      // 至少留一天，否则等于永不执行
      list.splice(at, 1);
    } else {
      list.push(day);
      list.sort((a, b) => a - b);
    }
    renderWeekdays();
    schedulePreviewRefresh();
  };
});

$('schedRows').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-act]');
  if (!btn) return;
  const id = Number(btn.dataset.id);
  const row = state.sched.rows.find(r => r.id === id);
  if (!row) return;
  const act = btn.dataset.act;

  if (act === 'edit') { openSchedForm(row); return; }

  if (act === 'load') {
    $('targets').value = row.targets || '';
    $('ports').value = row.port_spec || 'common';
    $('concurrency').value = row.concurrency || 250;
    syncProfileSelect();
    updateEstimate();
    showPane('paneScan');
    return;
  }

  if (act === 'del') {
    if (!confirm(`删除计划「${row.name}」？\n已产生的扫描历史与快照会保留。`)) return;
    try {
      await api(`/api/schedules/${id}`, { method: 'DELETE' });
      await loadSchedules();
      await loadOverview();
    } catch (e) { alert('删除失败：' + e.message); }
    return;
  }

  if (act === 'toggle') {
    try {
      await api(`/api/schedules/${id}/toggle`, { method: 'POST', body: { enabled: !row.enabled } });
      await loadSchedules();
      await loadOverview();
    } catch (e) { alert('操作失败：' + e.message); }
    return;
  }

  if (act === 'run') {
    btn.disabled = true;
    try {
      await api(`/api/schedules/${id}/run`, { method: 'POST' });
      if (state.pollTimer) clearInterval(state.pollTimer);
      state.pollTimer = setInterval(pollScan, 1200);
      await pollScan();
      await loadSchedules();
    } catch (e) {
      alert('启动失败：' + e.message);
    } finally {
      btn.disabled = false;
    }
  }
});

// 停在定时任务页时定时刷新「下次执行」的倒计时
setInterval(() => {
  if (state.pane === 'paneSchedule' && !state.sched.editing) {
    loadSchedules().catch(() => {});
  }
}, 30000);

// ---------- CVE 关联计划（独立于扫描计划） ----------
function cveSchedFreqPayload() {
  const mode = $('cveSchedMode').value;
  let interval = 360;
  if (mode === 'interval') {
    const v = Math.max(1, Number($('cveSchedIntervalValue').value) || 1);
    interval = v * Number($('cveSchedIntervalUnit').value || 60);
  }
  return {
    mode,
    at_time: $('cveSchedAtTime').value || '03:30',
    weekdays: state.cveSched.weekdays.join(','),
    interval_minutes: interval
  };
}

function syncCveSchedUI() {
  const mode = $('cveSchedMode').value;
  $('cveFreqAtTime').hidden = mode === 'interval';
  $('cveFreqInterval').hidden = mode !== 'interval';
  $('cveWeekdayPicker').hidden = mode !== 'weekly';
}

function renderCveWeekdays() {
  document.querySelectorAll('#cveWeekdayPicker .wd').forEach(b => {
    b.classList.toggle('on', state.cveSched.weekdays.includes(Number(b.dataset.day)));
  });
}

async function refreshCveSchedPreview() {
  try {
    const d = await api('/api/schedules/preview', { method: 'POST', body: cveSchedFreqPayload() });
    if (d.error) { $('cveSchedPreview').textContent = d.error; return; }
    const at = (d.next_run_at || '').replace('T', ' ').slice(0, 16);
    $('cveSchedPreview').textContent = `${d.freq_text} · 下次 ${at}（${d.next_in}）`;
  } catch (e) { $('cveSchedPreview').textContent = ''; }
}

function cveSchedPreviewRefresh() {
  if (state.cveSched.previewTimer) clearTimeout(state.cveSched.previewTimer);
  state.cveSched.previewTimer = setTimeout(refreshCveSchedPreview, 250);
}

function resetCveSchedForm() {
  state.cveSched.editing = null;
  state.cveSched.weekdays = [1, 2, 3, 4, 5];
  $('cveSchedFormTitle').textContent = '新建关联计划';
  $('cveSchedFormHint').textContent = '';
  $('cveSchedName').value = '';
  $('cveSchedMode').value = 'daily';
  $('cveSchedAtTime').value = '03:30';
  $('cveSchedIntervalValue').value = 6;
  $('cveSchedIntervalUnit').value = '60';
  $('cveSchedEnabled').checked = true;
  $('cveSchedErr').textContent = '';
  renderCveWeekdays();
  syncCveSchedUI();
  refreshCveSchedPreview();
}

function openCveSchedForm(row) {
  $('cveSchedFormPanel').hidden = false;
  if (!row) { resetCveSchedForm(); $('cveSchedName').focus(); return; }
  state.cveSched.editing = row.id;
  state.cveSched.weekdays = (row.weekday_list && row.weekday_list.length)
    ? row.weekday_list.slice() : [1, 2, 3, 4, 5];
  $('cveSchedFormTitle').textContent = `编辑关联计划 #${row.id}`;
  $('cveSchedFormHint').textContent = row.freq_text || '';
  $('cveSchedName').value = row.name || '';
  $('cveSchedMode').value = row.mode || 'daily';
  $('cveSchedAtTime').value = row.at_time || '03:30';
  const minutes = Number(row.interval_minutes) || 360;
  if (minutes % 60 === 0) {
    $('cveSchedIntervalValue').value = minutes / 60;
    $('cveSchedIntervalUnit').value = '60';
  } else {
    $('cveSchedIntervalValue').value = minutes;
    $('cveSchedIntervalUnit').value = '1';
  }
  $('cveSchedEnabled').checked = !!row.enabled;
  $('cveSchedErr').textContent = '';
  renderCveWeekdays();
  syncCveSchedUI();
  refreshCveSchedPreview();
  $('cveSchedFormPanel').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

function cveSchedRowHtml(r) {
  const pill = r.enabled ? '<span class="pill on">启用</span>' : '<span class="pill off">停用</span>';
  const last = r.last_run_at
    ? `${esc((r.last_run_at || '').replace('T', ' ').slice(5, 16))} · ${esc(r.last_status || '')}`
      + `<div class="muted small">${esc(r.last_message || '')}</div>`
    : '<span class="muted small">尚未执行</span>';
  const next = r.enabled
    ? `<div class="next-run"><div class="rel">${esc(r.next_in || '')}</div>
         <div class="abs">${esc((r.next_run_at || '').replace('T', ' ').slice(0, 16))}</div></div>`
    : '<span class="muted small">未排期</span>';
  return `
    <tr class="${r.enabled ? '' : 'sched-off'}">
      <td>${pill}</td>
      <td><div class="sched-name">${esc(r.name)}</div></td>
      <td class="muted small">${esc(r.freq_text)}</td>
      <td>${next}</td>
      <td class="last-run">${last}
        ${r.skip_count ? `<div class="muted small">跳过 ${r.skip_count} 次</div>` : ''}</td>
      <td>
        <div class="sched-actions">
          <button class="btn ghost" data-act="run" data-id="${r.id}" data-write title="立即跑一轮关联">运行</button>
          <button class="btn ghost" data-act="toggle" data-id="${r.id}" data-write>${r.enabled ? '停用' : '启用'}</button>
          <button class="btn ghost" data-act="edit" data-id="${r.id}" data-write>编辑</button>
          <button class="btn ghost danger" data-act="del" data-id="${r.id}" data-write>删除</button>
        </div>
      </td>
    </tr>`;
}

async function loadCveSchedules() {
  try {
    const d = await api('/api/cve/schedules');
    state.cveSched.rows = d.rows || [];
    state.cveSched.meta = d.scheduler || {};
    const active = state.cveSched.rows.filter(r => r.enabled).length;
    const info = $('cveSchedInfo');
    if (d.cve_enabled === false) {
      info.textContent = 'CVE 关联已在配置中关闭（cve.enabled），计划不会触发';
    } else if (state.cveSched.meta.enabled === false) {
      info.textContent = '调度器已在配置中关闭（schedule.enabled），计划不会自动触发';
    } else {
      info.textContent = `按频率自动跑情报关联，不重新扫描 · 共 ${state.cveSched.rows.length} 个计划（启用 ${active}）`;
    }
    $('cveSchedRows').innerHTML = state.cveSched.rows.length
      ? state.cveSched.rows.map(cveSchedRowHtml).join('')
      : '<tr><td colspan="6" class="empty">还没有关联计划：点右上角「新建关联计划」，让情报定期自动更新</td></tr>';
  } catch (e) {
    $('cveSchedRows').innerHTML = `<tr><td colspan="6" class="empty">加载失败：${esc(e.message)}</td></tr>`;
  }
}

async function saveCveSchedule() {
  const body = Object.assign({
    name: $('cveSchedName').value.trim(),
    enabled: $('cveSchedEnabled').checked
  }, cveSchedFreqPayload());
  if (!body.name) { $('cveSchedErr').textContent = '请填写计划名称'; return; }
  $('cveSchedSave').disabled = true;
  $('cveSchedErr').textContent = '';
  try {
    if (state.cveSched.editing) {
      await api(`/api/cve/schedules/${state.cveSched.editing}`, { method: 'PUT', body });
    } else {
      await api('/api/cve/schedules', { method: 'POST', body });
    }
    $('cveSchedFormPanel').hidden = true;
    resetCveSchedForm();
    await loadCveSchedules();
  } catch (e) {
    $('cveSchedErr').textContent = e.message;
  } finally {
    $('cveSchedSave').disabled = false;
  }
}

$('cveSchedNew').onclick = () => openCveSchedForm(null);
$('cveSchedCancel').onclick = () => { $('cveSchedFormPanel').hidden = true; resetCveSchedForm(); };
$('cveSchedSave').onclick = saveCveSchedule;
$('cveSchedMode').onchange = () => { syncCveSchedUI(); cveSchedPreviewRefresh(); };
$('cveSchedAtTime').oninput = cveSchedPreviewRefresh;
$('cveSchedIntervalValue').oninput = cveSchedPreviewRefresh;
$('cveSchedIntervalUnit').onchange = cveSchedPreviewRefresh;
document.querySelectorAll('#cveWeekdayPicker .wd').forEach(btn => {
  btn.onclick = () => {
    const day = Number(btn.dataset.day);
    const list = state.cveSched.weekdays;
    const at = list.indexOf(day);
    if (at >= 0) {
      if (list.length === 1) return;
      list.splice(at, 1);
    } else {
      list.push(day);
      list.sort((a, b) => a - b);
    }
    renderCveWeekdays();
    cveSchedPreviewRefresh();
  };
});

$('cveSchedRows').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-act]');
  if (!btn) return;
  const id = Number(btn.dataset.id);
  const row = state.cveSched.rows.find(r => r.id === id);
  if (!row) return;
  const act = btn.dataset.act;
  if (act === 'edit') { openCveSchedForm(row); return; }
  if (act === 'del') {
    if (!confirm(`删除关联计划「${row.name}」？`)) return;
    try { await api(`/api/cve/schedules/${id}`, { method: 'DELETE' }); await loadCveSchedules(); }
    catch (e) { alert('删除失败：' + e.message); }
    return;
  }
  if (act === 'toggle') {
    try {
      await api(`/api/cve/schedules/${id}/toggle`, { method: 'POST', body: { enabled: !row.enabled } });
      await loadCveSchedules();
    } catch (e) { alert('操作失败：' + e.message); }
    return;
  }
  if (act === 'run') {
    btn.disabled = true;
    try {
      await api(`/api/cve/schedules/${id}/run`, { method: 'POST' });
      if (state.cve.pollTimer) clearInterval(state.cve.pollTimer);
      state.cve.pollTimer = setInterval(pollCve, 1500);
      await pollCve();
      showPane('paneCve');
    } catch (e) { alert('启动失败：' + e.message); }
    finally { btn.disabled = false; }
  }
});

// 停在关联计划页时定时刷新倒计时
setInterval(() => {
  if (state.pane === 'paneCveSchedule' && !state.cveSched.editing) {
    loadCveSchedules().catch(() => {});
  }
}, 30000);

// 导出走会话 Cookie 鉴权
for (const [id, fmt] of [['exportCsv', 'csv'], ['exportJson', 'json']]) {
  $(id).onclick = async () => {
    try {
      const r = await fetch(`/api/export?format=${fmt}`);
      if (r.status === 401) { showAuth(); return; }
      if (!r.ok) throw new Error(r.statusText);
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `assetlens-assets.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      console.error('导出失败', e);
      alert('导出失败：' + e.message);
    }
  };
}

// ---------- 用户管理 ----------
const AUDIT_LABEL = {
  login: '登录', password: '修改口令', 'user.add': '新增账号',
  'user.update': '修改账号', 'user.delete': '删除账号',
  'notify.channel.add': '新增通知渠道', 'notify.channel.update': '修改通知渠道',
  'notify.channel.delete': '删除通知渠道', 'notify.channel.test': '测试通知渠道',
  'notify.rule.add': '新增推送规则', 'notify.rule.update': '修改推送规则',
  'notify.rule.delete': '删除推送规则', 'notify.rule.test': '测试推送规则',
};

function applyRole() {
  const me = state.me || {};
  const role = me.role || 'admin';
  document.body.dataset.role = role;      // CSS 按角色隐藏写操作（含动态渲染的按钮）
  const box = $('meBox');
  const logged = state.meta && state.meta.auth_required && me.via !== 'open';
  box.hidden = !logged;
  if (logged) {
    $('meName').textContent = me.username || '-';
    $('meRole').textContent = me.role_label || ROLE_LABEL[role] || '';
  }
  if (!me.can_admin && state.pane === 'paneUsers') showPane('paneAssets');
}

async function loadUsers() {
  if (!state.me || !state.me.can_admin) return;
  const data = await api('/api/users');
  state.users = data;
  const sel = $('nuRole');
  if (!sel.options.length) {
    sel.innerHTML = data.roles.map(r => `<option value="${r.id}">${esc(r.label)}</option>`).join('');
    sel.value = 'viewer';
  }
  renderUsers(data.users);
  renderAudit(data.audit || []);
}

function renderUsers(rows) {
  if (!rows.length) {
    $('userRows').innerHTML = '<tr><td colspan="6" class="empty">还没有账号：上面建一个管理员，之后就用账号登录</td></tr>';
    return;
  }
  const me = state.me || {};
  $('userRows').innerHTML = rows.map(u => {
    const isMe = u.username === me.username;
    const roleSel = `<select class="role-select" data-act="role" data-id="${u.id}">`
      + ['viewer', 'operator', 'admin'].map(r =>
        `<option value="${r}"${u.role === r ? ' selected' : ''}>${ROLE_LABEL[r]}</option>`).join('')
      + '</select>';
    return `<tr class="${u.enabled ? '' : 'row-offline'}">
      <td>${esc(u.username)}${isMe ? ' <span class="muted small">（当前）</span>' : ''}</td>
      <td>${roleSel}</td>
      <td>${u.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge offline">禁用</span>'}</td>
      <td class="muted small">${u.last_login_at
        ? esc(u.last_login_at.replace('T', ' ')) + (u.last_login_ip ? `<div>${esc(u.last_login_ip)}</div>` : '')
        : '-'}</td>
      <td class="muted small">${u.created_at ? esc(u.created_at.replace('T', ' ')) : '-'}</td>
      <td class="row-actions">
        <button class="btn ghost" data-act="pass" data-id="${u.id}" data-name="${esc(u.username)}">重置口令</button>
        <button class="btn ghost" data-act="toggle" data-id="${u.id}" data-enabled="${u.enabled ? 1 : 0}"
          ${isMe ? 'disabled' : ''}>${u.enabled ? '禁用' : '启用'}</button>
        <button class="btn danger" data-act="del" data-id="${u.id}" data-name="${esc(u.username)}"
          ${isMe ? 'disabled' : ''}>删除</button>
      </td>
    </tr>`;
  }).join('');
}

function renderAudit(rows) {
  if (!rows.length) {
    $('auditRows').innerHTML = '<tr><td colspan="6" class="empty">暂无记录</td></tr>';
    return;
  }
  $('auditRows').innerHTML = rows.map(r => `<tr class="${r.result === 'fail' ? 'row-offline' : ''}">
    <td class="muted small">${esc((r.ts || '').replace('T', ' '))}</td>
    <td>${esc(r.username || '-')}</td>
    <td>${esc(AUDIT_LABEL[r.action] || r.action || '-')}</td>
    <td class="muted small">${esc(r.target || '-')}</td>
    <td>${r.result === 'fail' ? '<span class="badge offline">失败</span>' : '<span class="badge ok">成功</span>'}</td>
    <td class="muted small">${esc(r.ip || '-')}</td>
  </tr>`).join('');
}

$('userRows').addEventListener('change', async (e) => {
  const sel = e.target.closest('select[data-act="role"]');
  if (!sel) return;
  try {
    await api(`/api/users/${sel.dataset.id}`, { method: 'PATCH', body: { role: sel.value } });
    await loadUsers();
  } catch (err) {
    $('nuErr').textContent = err.message || '修改角色失败';
    await loadUsers().catch(() => {});
  }
});

$('userRows').addEventListener('click', async (e) => {
  const btn = e.target.closest('button[data-act]');
  if (!btn) return;
  const id = btn.dataset.id;
  const act = btn.dataset.act;
  if (act === 'pass') {
    openPwd({ id, name: btn.dataset.name });
    return;
  }
  btn.disabled = true;
  try {
    if (act === 'toggle') {
      await api(`/api/users/${id}`, { method: 'PATCH', body: { enabled: btn.dataset.enabled !== '1' } });
    } else if (act === 'del') {
      if (!confirm(`确定删除账号「${btn.dataset.name}」？该账号的登录会话会立即失效。`)) { btn.disabled = false; return; }
      await api(`/api/users/${id}`, { method: 'DELETE' });
    }
    await loadUsers();
  } catch (err) {
    alert(err.message || '操作失败');
    btn.disabled = false;
  }
});

$('nuAdd').onclick = async () => {
  $('nuErr').textContent = '';
  const body = {
    username: $('nuName').value.trim(),
    password: $('nuPass').value,
    role: $('nuRole').value,
  };
  if (!body.username || !body.password) { $('nuErr').textContent = '用户名和口令都要填'; return; }
  $('nuAdd').disabled = true;
  try {
    await api('/api/users', { method: 'POST', body });
    $('nuName').value = '';
    $('nuPass').value = '';
    await loadUsers();
  } catch (err) {
    $('nuErr').textContent = err.message || '创建失败';
  } finally {
    $('nuAdd').disabled = false;
  }
};

$('userRefresh').onclick = () => loadUsers().catch(e => alert(e.message || '刷新失败'));

// ---------- 改口令 ----------
function openPwd(target) {
  state.pwdTarget = target || null;
  $('pwdTitle').textContent = target ? `重置「${target.name}」的口令` : '修改我的口令';
  $('pwdOldBlock').hidden = !!target;
  $('pwdHint').textContent = target
    ? '重置后该账号在其它终端上的登录会立即失效'
    : '改完其它终端上的登录会话会立即失效';
  $('pwdOld').value = '';
  $('pwdNew').value = '';
  $('pwdNew2').value = '';
  $('pwdErr').textContent = '';
  $('pwdModal').hidden = false;
  setTimeout(() => (target ? $('pwdNew') : $('pwdOld')).focus(), 30);
}

function closePwd() {
  $('pwdModal').hidden = true;
  state.pwdTarget = null;
}

async function savePwd() {
  const target = state.pwdTarget;
  const p1 = $('pwdNew').value;
  const p2 = $('pwdNew2').value;
  if (p1 !== p2) { $('pwdErr').textContent = '两次输入的口令不一致'; return; }
  if (p1.length < 8) { $('pwdErr').textContent = '口令至少 8 位'; return; }
  $('pwdErr').textContent = '';
  $('pwdSave').disabled = true;
  try {
    if (target) {
      await api(`/api/users/${target.id}`, { method: 'PATCH', body: { password: p1 } });
    } else {
      await api('/api/me/password', {
        method: 'POST',
        body: { old_password: $('pwdOld').value, new_password: p1 },
      });
    }
    closePwd();
    if (state.pane === 'paneUsers') loadUsers().catch(() => {});
  } catch (err) {
    $('pwdErr').textContent = err.message || '保存失败';
  } finally {
    $('pwdSave').disabled = false;
  }
}

$('pwdSave').onclick = savePwd;
$('pwdCancel').onclick = closePwd;
$('pwdBtn').onclick = () => openPwd(null);

async function init() {
  try {
    state.meta = await api('/api/meta', { silent: true });
    $('appVersion').textContent = 'v' + state.meta.version;
    $('tlsChip').hidden = !state.meta.https;
    if (state.meta.auth_required) {
      if (!state.me) {
        try {
          state.me = await api('/api/me', { silent: true });
        } catch (e) {
          showAuth('');
          return;
        }
      }
    } else {
      state.me = { username: 'local', role: 'admin', role_label: '管理员',
                   via: 'open', can_write: true, can_admin: true };
    }
    $('authOverlay').hidden = true;          // 验证通过才关闭遮罩
    $('authErr').textContent = '';
    applyRole();
    const fr = state.meta.fingerprint_rules;
    $('ruleInfo').innerHTML = `<div>指纹库 ${fr.http} Web · ${fr.services} 服务</div>`
      + `<div>${fr.ports} 个端口映射</div>`;
    try { await loadPortProfiles(); }
    catch (e) { console.error('端口集加载失败', e); }
    await loadOverview();
    await loadAssets();
    await pollScan();
    loadCveMeta();
    // 预取一次趋势数据：进页面时不用等
    loadTrend().catch(() => {});
    loadSchedules().catch(() => {});
    // 支持 #cve / #trend 这类直达链接，刷新后停留在原页面
    const hash = (location.hash || '').replace('#', '').toLowerCase();
    if (hash) showPane('pane' + hash.charAt(0).toUpperCase() + hash.slice(1));
  } catch (e) {
    if (e.status !== 401) console.error(e);
  }
}
// ---------- 消息推送 ----------
const NOTIFY_TYPE = {
  wecom: '企业微信', dingtalk: '钉钉', feishu: '飞书',
  webhook: 'Webhook', email: '邮件'
};
const NOTIFY_KIND = { asset: '新发现资产', vuln: '新发现漏洞' };
const NOTIFY_SEV = {
  critical: '严重', high: '高危', medium: '中危', low: '低危'
};

function splitTokens(raw) {
  return String(raw || '').replace(/，/g, ',').split(',')
    .map(x => x.trim()).filter(Boolean);
}

function ruleConfig(row) {
  try {
    const v = JSON.parse(row.config || '{}');
    return v && typeof v === 'object' ? v : {};
  } catch (e) { return {}; }
}

function ruleDesc(row) {
  const c = ruleConfig(row);
  const parts = [];
  parts.push((c.targets || []).length
    ? `资产 ${c.targets.join('/')}` : '全部资产');
  parts.push((c.services || []).length
    ? `服务 ${c.services.join('/')}` : '全部服务');
  if (row.kind === 'asset') {
    const ev = (c.events || ['host', 'service']).map(x =>
      x === 'host' ? '主机' : '服务').join('+');
    parts.push(ev);
    if ((c.schedules || []).length) parts.push(`计划 ${c.schedules.length} 个`);
  } else {
    const sev = (c.severities || []).map(x => NOTIFY_SEV[x] || x).join('/');
    if (sev) parts.push(sev);
    if (c.kev_only) parts.push('仅KEV');
    if (c.exploit_only) parts.push('有利用线索');
    if (c.min_cvss) parts.push(`CVSS≥${c.min_cvss}`);
  }
  parts.push(c.schedule_only === false ? '含手动触发' : '仅定时');
  return parts.join(' · ');
}

async function loadNotify() {
  try {
    const meta = await api('/api/notify/meta');
    const [rules, hist] = await Promise.all([
      api('/api/notify/rules'), api('/api/notify/history')
    ]);
    state.notify.meta = meta;
    state.notify.rules = rules.rows || [];
    state.notify.history = hist.rows || [];
    renderNotifyMeta(meta);
    renderChannels(meta.channels || []);
    renderRules(state.notify.rules, meta);
    renderHistory(state.notify.history);
  } catch (e) {
    console.error('消息推送加载失败', e);
  }
}

function fillSuggest(el, items, inputId, opts) {
  if (!el) return;
  const o = opts || {};
  const list = (items || []).slice(0, o.limit || 14);
  if (!list.length) {
    el.innerHTML = '<span class="empty">暂无可选项，可直接输入</span>';
    return;
  }
  el.innerHTML = list.map(x =>
    `<button type="button" data-v="${esc(x)}" title="点击加入">${esc(x)}</button>`).join('');
  el.onclick = (ev) => {
    const b = ev.target.closest('button[data-v]');
    if (!b) return;
    const val = b.dataset.v;
    if (o.toggle) {
      const set = state.notify.schedSelected;
      const i = set.indexOf(Number(val));
      if (i >= 0) set.splice(i, 1); else set.push(Number(val));
      b.classList.toggle('active', set.indexOf(Number(val)) >= 0);
    } else {
      const input = $(inputId);
      const cur = splitTokens(input.value);
      if (!cur.some(x => x === val)) cur.push(val);
      input.value = cur.join(', ');
    }
  };
}

function renderNotifyMeta(meta) {
  const ipList = $('ipList');
  if (ipList) ipList.innerHTML = (meta.ips || []).map(
    ip => `<option value="${esc(ip)}"></option>`).join('');
  fillSuggest($('targetSuggest'), meta.ips || [], 'ruleTargets', { limit: 12 });
  const facets = meta.facets || {};
  const svcItems = [...(facets.products || []), ...(facets.services || []),
                    ...(facets.ports || []).map(String)];
  fillSuggest($('serviceSuggest'), svcItems, 'ruleServices', { limit: 18 });
  const schedEl = $('ruleSchedSuggest');
  if (schedEl) {
    const schedItems = meta.schedules || [];
    if (!schedItems.length) {
      schedEl.innerHTML = '<span class="empty">还没有定时任务，可新建后回来选</span>';
    } else {
      schedEl.innerHTML = schedItems.map(s =>
        `<button type="button" data-v="${s.id}" title="${esc(s.name)}">${esc(s.name)}</button>`
      ).join('');
      schedEl.onclick = (ev) => {
        const b = ev.target.closest('button[data-v]');
        if (!b) return;
        const id = Number(b.dataset.v);
        const set = state.notify.schedSelected;
        const i = set.indexOf(id);
        if (i >= 0) set.splice(i, 1); else set.push(id);
        b.classList.toggle('active', set.indexOf(id) >= 0);
      };
    }
  }
  const chSel = $('ruleChannel');
  if (chSel) {
    const cur = chSel.value;
    chSel.innerHTML = (meta.channels || []).map(ch =>
      `<option value="${ch.id}">${esc(ch.name)}${ch.enabled ? '' : '（停用）'}</option>`
    ).join('');
    if (cur && chSel.querySelector(`option[value="${cur}"]`)) chSel.value = cur;
  }
}

function renderChannels(rows) {
  $('chRows').innerHTML = rows.length ? rows.map(r => {
    const dest = r.type === 'email' ? r.recipients : r.url;
    const tested = r.last_test_at
      ? `${esc(String(r.last_test_at).slice(5, 16))}<br>`
        + `<span class="${r.last_test_status === 'ok' ? 'badge ok' : 'tag red'}">`
        + `${esc(r.last_test_status || '-')}</span>` : '-';
    return `<tr>
      <td><span class="badge ${r.enabled ? 'ok' : ''}">${r.enabled ? '启用' : '停用'}</span></td>
      <td>${esc(r.name)}</td>
      <td>${esc(NOTIFY_TYPE[r.type] || r.type)}</td>
      <td class="notify-desc" title="${esc(dest || '')}">${esc(dest || '-')}</td>
      <td class="small">${tested}</td>
      <td class="row-actions">
        <button class="btn ghost" data-act="edit" data-id="${r.id}" data-write>编辑</button>
        <button class="btn ghost" data-act="test" data-id="${r.id}" data-write>测试</button>
        <button class="btn ghost" data-act="del" data-id="${r.id}" data-write>删除</button>
      </td>
    </tr>`;
  }).join('') : '<tr><td colspan="6" class="muted small">还没有通知渠道，先新建一个</td></tr>';
}

function renderRules(rows, meta) {
  const chMap = {};
  for (const ch of (meta.channels || [])) chMap[ch.id] = ch.name;
  $('ruleRows').innerHTML = rows.length ? rows.map(r => `<tr>
    <td><span class="badge ${r.enabled ? 'ok' : ''}">${r.enabled ? '启用' : '停用'}</span></td>
    <td>${esc(r.name)}</td>
    <td>${esc(NOTIFY_KIND[r.kind] || r.kind)}</td>
    <td>${esc(chMap[r.channel_id] || '未绑定')}</td>
    <td class="notify-desc small" title="${esc(ruleDesc(r))}">${esc(ruleDesc(r))}</td>
    <td class="small">${r.fire_count || 0} 次<br><span class="muted">${r.last_fired_at ? esc(String(r.last_fired_at).slice(5, 16)) : '-'}</span></td>
    <td class="row-actions">
      <button class="btn ghost" data-act="edit" data-id="${r.id}" data-write>编辑</button>
      <button class="btn ghost" data-act="test" data-id="${r.id}" data-write>测试</button>
      <button class="btn ghost" data-act="toggle" data-id="${r.id}" data-write>${r.enabled ? '停用' : '启用'}</button>
      <button class="btn ghost" data-act="del" data-id="${r.id}" data-write>删除</button>
    </td>
  </tr>`).join('') : '<tr><td colspan="7" class="muted small">还没有推送规则。建议先建渠道，再按资产或漏洞建规则</td></tr>';
}

function renderHistory(rows) {
  $('histRows').innerHTML = rows.length ? rows.map(r => `<tr>
    <td class="small">${esc(String(r.created_at || '').slice(0, 16).replace('T', ' '))}</td>
    <td>${esc(r.rule_name || '-')}</td>
    <td>${esc(r.channel_name || '-')}</td>
    <td class="notify-desc" title="${esc(r.content || '')}">${esc(r.title || '')}</td>
    <td><span class="badge ${r.status === 'ok' ? 'ok' : ''}">${r.status === 'ok' ? '成功' : '失败'}</span></td>
    <td class="small muted" title="${esc(r.error || '')}">${esc(r.error || '已送达')}</td>
  </tr>`).join('') : '<tr><td colspan="6" class="muted small">还没有推送记录</td></tr>';
  $('histInfo').textContent = `最近 ${rows.length} 条`;
}

function syncChannelType() {
  const typ = $('chType').value;
  const email = typ === 'email';
  const teams = typ === 'teams';
  const serverchan = typ === 'serverchan';
  const pushplus = typ === 'pushplus';
  $('chRecipientsWrap').hidden = !email;
  $('chSmtpWrap').hidden = !email;
  const secretHint = teams ? 'Teams Webhook 无需密钥，留空即可'
    : serverchan ? 'Server酱无需密钥，SendKey 已包含在下面的 URL 里'
    : pushplus ? 'PushPlus 的 token（也可放在 URL 里）'
    : ($('chSecret').dataset.baseHint || '群机器人的加签 secret');
  $('chSecret').placeholder = secretHint;
  let urlHint = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...';
  if (email) urlHint = '邮件渠道不需要 Webhook 地址';
  else if (teams) urlHint = 'Teams 频道「连接器/Webhook」里生成的 URL（https://...）';
  else if (serverchan) urlHint = 'Server酱 SendKey 的完整地址，如 https://sctapi.ftqq.com/SCTxxxxx.send';
  else if (pushplus) urlHint = 'https://www.pushplus.plus/send（token 填在下方密钥里）';
  $('chUrl').placeholder = urlHint;
}

function openChannelForm(row) {
  state.notify.chEditing = row ? row.id : null;
  $('chName').value = row ? row.name || '' : '';
  $('chType').value = row ? row.type || 'webhook' : 'webhook';
  $('chUrl').value = row ? row.url || '' : '';
  $('chSecret').value = '';
  $('chSecret').dataset.baseHint = row && row.has_secret
    ? '已配置签名密钥，留空表示保持不变'
    : '群机器人的加签 secret';
  $('chSecret').placeholder = $('chSecret').dataset.baseHint;
  $('chRecipients').value = row ? row.recipients || '' : '';
  // 邮件渠道：回填自带 SMTP 配置（密码后端不返回，留空）
  let rowSmtp = {};
  if (row && row.smtp_config) {
    try { rowSmtp = JSON.parse(row.smtp_config) || {}; } catch (_) { rowSmtp = {}; }
  }
  $('smtpHost').value = rowSmtp.host || '';
  $('smtpPort').value = rowSmtp.port || 25;
  $('smtpUser').value = rowSmtp.username || '';
  $('smtpPass').value = '';
  $('smtpPass').placeholder = row && row.has_smtp_password
    ? '已配置密码，留空表示保持不变' : '邮箱密码 / 应用专用密码';
  $('smtpFrom').value = rowSmtp.from || '';
  $('smtpStarttls').checked = rowSmtp.starttls !== false;
  $('chEnabled').checked = row ? !!row.enabled : true;
  $('chErr').textContent = '';
  $('chTestResult').textContent = '';
  $('chFormPanel').hidden = false;
  syncChannelType();
}

function closeChannelForm() {
  $('chFormPanel').hidden = true;
  state.notify.chEditing = null;
}

function channelBody() {
  const body = {
    name: $('chName').value.trim(),
    type: $('chType').value,
    url: $('chUrl').value.trim(),
    secret: $('chSecret').value.trim(),
    recipients: $('chRecipients').value.trim(),
    enabled: $('chEnabled').checked
  };
  if (body.type === 'email') {
    body.smtp_config = {
      host: $('smtpHost').value.trim(),
      port: $('smtpPort').value.trim(),
      username: $('smtpUser').value.trim(),
      password: $('smtpPass').value,
      from: $('smtpFrom').value.trim(),
      starttls: $('smtpStarttls').checked
    };
  }
  return body;
}

async function saveChannel() {
  $('chErr').textContent = '';
  const body = channelBody();
  try {
    if (state.notify.chEditing) {
      await api(`/api/notify/channels/${state.notify.chEditing}`,
                { method: 'PUT', body });
    } else {
      await api('/api/notify/channels', { method: 'POST', body });
    }
    closeChannelForm();
    await loadNotify();
  } catch (e) { $('chErr').textContent = e.message || '保存失败'; }
}

async function testChannel(id, btn) {
  if (!id) { $('chErr').textContent = '请先保存渠道'; return; }
  if (btn) btn.disabled = true;
  $('chTestResult').textContent = '发送中…';
  try {
    const r = await api(`/api/notify/channels/${id}/test`, { method: 'POST' });
    const msg = r.ok ? '测试消息已发送' : ('发送失败：' + r.message);
    $('chTestResult').textContent = msg;
    if ($('chFormPanel').hidden) alert(msg);
    await loadNotify();
  } catch (e) {
    $('chTestResult').textContent = e.message || '测试失败';
    if ($('chFormPanel').hidden) alert(e.message || '测试失败');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function syncRuleKind() {
  const asset = $('ruleKind').value === 'asset';
  $('ruleAssetOnly').hidden = !asset;
  $('ruleVulnOnly').hidden = asset;
}

function openRuleForm(row) {
  state.notify.ruleEditing = row ? row.id : null;
  const c = row ? ruleConfig(row) : {};
  $('ruleName').value = row ? row.name || '' : '';
  $('ruleKind').value = row ? row.kind || 'asset' : 'asset';
  const chSel = $('ruleChannel');
  chSel.value = row && chSel.querySelector(`option[value="${row.channel_id}"]`)
    ? String(row.channel_id)
    : (chSel.options[0] ? chSel.options[0].value : '');
  $('ruleTargets').value = (c.targets || []).join(', ');
  $('ruleServices').value = (c.services || []).join(', ');
  const events = c.events || ['host', 'service'];
  $('ruleEvHost').checked = events.indexOf('host') >= 0;
  $('ruleEvService').checked = events.indexOf('service') >= 0;
  state.notify.schedSelected = (c.schedules || []).map(Number);
  document.querySelectorAll('#ruleSchedSuggest button[data-v]').forEach(b => {
    b.classList.toggle('active',
      state.notify.schedSelected.indexOf(Number(b.dataset.v)) >= 0);
  });
  const sevs = c.severities || [];
  document.querySelectorAll('#ruleSevs .sev').forEach(b => {
    b.checked = sevs.indexOf(b.value) >= 0;
  });
  $('ruleKevOnly').checked = !!c.kev_only;
  $('ruleExploitOnly').checked = !!c.exploit_only;
  $('ruleMinCvss').value = c.min_cvss || 0;
  $('ruleEnabled').checked = row ? !!row.enabled : true;
  $('ruleScheduleOnly').checked = c.schedule_only !== false;
  $('ruleErr').textContent = '';
  $('ruleFormPanel').hidden = false;
  syncRuleKind();
}

function closeRuleForm() {
  $('ruleFormPanel').hidden = true;
  state.notify.ruleEditing = null;
}

function ruleBody() {
  const cfg = {
    targets: splitTokens($('ruleTargets').value),
    services: splitTokens($('ruleServices').value),
    schedule_only: $('ruleScheduleOnly').checked
  };
  if ($('ruleKind').value === 'asset') {
    const events = [];
    if ($('ruleEvHost').checked) events.push('host');
    if ($('ruleEvService').checked) events.push('service');
    cfg.events = events;
    cfg.schedules = state.notify.schedSelected.slice();
  } else {
    cfg.severities = [...document.querySelectorAll('#ruleSevs .sev:checked')]
      .map(x => x.value);
    cfg.kev_only = $('ruleKevOnly').checked;
    cfg.exploit_only = $('ruleExploitOnly').checked;
    cfg.min_cvss = parseFloat($('ruleMinCvss').value) || 0;
  }
  return {
    name: $('ruleName').value.trim(),
    kind: $('ruleKind').value,
    channel_id: Number($('ruleChannel').value || 0),
    enabled: $('ruleEnabled').checked,
    config: cfg
  };
}

async function saveRule() {
  $('ruleErr').textContent = '';
  const body = ruleBody();
  try {
    if (state.notify.ruleEditing) {
      await api(`/api/notify/rules/${state.notify.ruleEditing}`,
                { method: 'PUT', body });
    } else {
      await api('/api/notify/rules', { method: 'POST', body });
    }
    closeRuleForm();
    await loadNotify();
  } catch (e) { $('ruleErr').textContent = e.message || '保存失败'; }
}

async function testRule(id) {
  try {
    const r = await api(`/api/notify/rules/${id}/test`, { method: 'POST' });
    const msg = r.ok ? '示例消息已发送' : '发送失败，请检查渠道配置';
    $('ruleErr').textContent = msg;
    alert(msg);
    await loadNotify();
  } catch (e) { alert(e.message || '测试失败'); }
}

$('chNew').onclick = () => openChannelForm();
$('chCancel').onclick = closeChannelForm;
$('chSave').onclick = saveChannel;
$('chType').onchange = syncChannelType;
$('chTest').onclick = () => testChannel(state.notify.chEditing);

$('chRows').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-act]');
  if (!btn) return;
  const id = Number(btn.dataset.id);
  const row = (state.notify.meta ? state.notify.meta.channels : [])
    .find(r => r.id === id);
  const act = btn.dataset.act;
  if (act === 'edit') { openChannelForm(row); return; }
  if (act === 'test') { await testChannel(id, btn); return; }
  if (act === 'del') {
    if (!confirm(`删除通知渠道「${row ? row.name : id}」？使用它的规则会解绑。`)) return;
    try {
      await api(`/api/notify/channels/${id}`, { method: 'DELETE' });
      await loadNotify();
    } catch (e) { alert('删除失败：' + e.message); }
  }
});

$('ruleNew').onclick = () => {
  if (!state.notify.meta || !(state.notify.meta.channels || []).some(c => c.enabled)) {
    alert('请先新建并启用一个通知渠道');
    return;
  }
  openRuleForm();
};
$('ruleCancel').onclick = closeRuleForm;
$('ruleSave').onclick = saveRule;
$('ruleKind').onchange = syncRuleKind;

$('ruleRows').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-act]');
  if (!btn) return;
  const id = Number(btn.dataset.id);
  const row = state.notify.rules.find(r => r.id === id);
  if (!row) return;
  const act = btn.dataset.act;
  if (act === 'edit') { openRuleForm(row); return; }
  if (act === 'test') { await testRule(id); return; }
  if (act === 'toggle') {
    try {
      await api(`/api/notify/rules/${id}/toggle`,
                { method: 'POST', body: { enabled: !row.enabled } });
      await loadNotify();
    } catch (e) { alert('操作失败：' + e.message); }
    return;
  }
  if (act === 'del') {
    if (!confirm(`删除推送规则「${row.name}」？`)) return;
    try {
      await api(`/api/notify/rules/${id}`, { method: 'DELETE' });
      await loadNotify();
    } catch (e) { alert('删除失败：' + e.message); }
  }
});

$('notifyRefresh').onclick = () => loadNotify();

init();
