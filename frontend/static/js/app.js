/* ══ AI Memory Forensics Framework — Frontend App ══ */

const API = '';
let currentJob = null;
let pollTimer = null;
let analysisData = null;
let allProcesses = [];
let allIOCs = [];

/* ══ Navigation ══ */
const pages = {
  analyze:   { el: 'page-analyze',    title: 'Memory Analysis',      sub: 'Upload or provide a path to a Windows memory dump' },
  results:   { el: 'page-results',    title: 'Analysis Results',     sub: 'Overview of detected threats and anomalies' },
  processes: { el: 'page-processes',  title: 'Process Analysis',     sub: 'All extracted processes with risk scoring' },
  iocs:      { el: 'page-iocs',       title: 'Indicators of Compromise', sub: 'Extracted IOCs from memory artifacts' },
  timeline:  { el: 'page-timeline',   title: 'Attack Timeline',      sub: 'Chronological reconstruction of attacker activity' },
  mitre:     { el: 'page-mitre',      title: 'MITRE ATT&CK',         sub: 'Identified attack techniques mapped to ATT&CK framework' },
  report:    { el: 'page-report',     title: 'Forensic Report',      sub: 'Download the full PDF investigation report' },
};

function navigate(page) {
  document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.page').forEach(el => el.classList.remove('active'));
  document.querySelector(`[data-page="${page}"]`)?.classList.add('active');

  const cfg = pages[page];
  if (!cfg) return;
  document.getElementById('page-title').textContent = cfg.title;
  document.getElementById('page-sub').textContent = cfg.sub;

  const pg = document.getElementById(cfg.el);
  if (pg) pg.classList.add('active');

  // Show no-data overlay on data pages when no analysis exists
  const dataPages = ['results','processes','iocs','timeline','mitre','report'];
  const noData = document.getElementById('no-data');
  if (dataPages.includes(page) && !analysisData) {
    noData.style.display = 'block';
    pg.style.display = 'none';
  } else {
    noData.style.display = 'none';
    if (pg) pg.style.display = 'block';
  }
}

document.querySelectorAll('.nav-item').forEach(el => {
  el.addEventListener('click', e => { e.preventDefault(); navigate(el.dataset.page); });
});

/* ══ Tab switching ══ */
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.tab;
    btn.closest('.card-body').querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.closest('.card-body').querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`tab-${tab}`)?.classList.add('active');
  });
});

/* ══ File Upload ══ */
const dropZone = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');
const fileSelected = document.getElementById('file-selected');
const fileName = document.getElementById('file-name');
const fileSize = document.getElementById('file-size');

dropZone.addEventListener('click', () => fileInput.click());
dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('drag-over'); });
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
dropZone.addEventListener('drop', e => {
  e.preventDefault(); dropZone.classList.remove('drag-over');
  const f = e.dataTransfer.files[0];
  if (f) setFile(f);
});
fileInput.addEventListener('change', () => { if (fileInput.files[0]) setFile(fileInput.files[0]); });
document.getElementById('clear-file').addEventListener('click', clearFile);

function setFile(f) {
  fileName.textContent = f.name;
  const mb = (f.size / 1048576).toFixed(1);
  fileSize.textContent = `(${mb} MB)`;
  dropZone.style.display = 'none';
  fileSelected.style.display = 'flex';
}
function clearFile() {
  fileInput.value = '';
  dropZone.style.display = 'block';
  fileSelected.style.display = 'none';
}

/* ══ Process search / filter ══ */
document.getElementById('proc-search').addEventListener('input', renderProcessTable);
document.getElementById('proc-filter').addEventListener('change', renderProcessTable);

/* ══ IOC tabs ══ */
document.querySelectorAll('.ioc-tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.ioc-tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    renderIOCs(btn.dataset.ioc);
  });
});

/* ══ Analyze ══ */
document.getElementById('analyze-btn').addEventListener('click', startAnalysis);

async function startAnalysis() {
  const file = fileInput.files[0];
  const path = document.getElementById('path-input').value.trim();
  const vtKey = document.getElementById('vt-key').value.trim();

  if (!file && !path) {
    showError('Please provide a memory dump file or file path.');
    return;
  }

  const fd = new FormData();
  if (file) fd.append('file', file);
  if (path) fd.append('file_path', path);
  if (vtKey) fd.append('virustotal_api_key', vtKey);

  setStatus('running');
  document.getElementById('analyze-btn').disabled = true;
  document.getElementById('progress-card').style.display = 'block';
  document.getElementById('error-card').style.display = 'none';
  updateProgress(5, 'Starting analysis...');

  try {
    const res = await fetch(`${API}/api/analyze`, { method: 'POST', body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Server error');
    currentJob = data.job_id;
    document.getElementById('job-badge').style.display = 'flex';
    document.getElementById('job-id-label').textContent = `Job: ${currentJob.slice(0, 8)}`;
    pollJob();
  } catch (err) {
    showError(err.message);
    document.getElementById('analyze-btn').disabled = false;
    setStatus('error');
  }
}

function pollJob() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    try {
      const res = await fetch(`${API}/api/job/${currentJob}`);
      const job = await res.json();
      handleJobUpdate(job);
    } catch (err) {
      console.error('Poll error:', err);
    }
  }, 1200);
}

function handleJobUpdate(job) {
  const prog = job.progress || 0;
  const stage = job.stage || '';
  updateProgress(prog, stage);

  if (job.status === 'complete') {
    clearInterval(pollTimer);
    analysisData = job.results;
    document.getElementById('analyze-btn').disabled = false;
    document.getElementById('progress-status-badge').textContent = 'Complete';
    document.getElementById('progress-status-badge').className = 'badge badge-green';
    setStatus('ready');
    populateAllPages(analysisData);
    navigate('results');
  } else if (job.status === 'error') {
    clearInterval(pollTimer);
    showError(job.error || 'Analysis failed.');
    document.getElementById('analyze-btn').disabled = false;
    setStatus('error');
  }
}

function updateProgress(pct, stage) {
  document.getElementById('progress-fill').style.width = pct + '%';
  document.getElementById('progress-pct').textContent = pct + '%';
  document.getElementById('progress-stage').textContent = stage;

  // Update pipeline dots
  const stageMap = [
    [0, 14],   // Parse
    [15, 29],  // Processes
    [30, 49],  // AI
    [50, 64],  // YARA
    [65, 77],  // IOCs
    [78, 89],  // Timeline
    [90, 100], // Report
  ];
  document.querySelectorAll('.pipe-step').forEach((el, i) => {
    const [lo, hi] = stageMap[i] || [0, 0];
    el.classList.remove('active', 'done');
    if (pct > hi) el.classList.add('done');
    else if (pct >= lo) el.classList.add('active');
  });
}

function showError(msg) {
  const card = document.getElementById('error-card');
  document.getElementById('error-msg').textContent = '⚠ ' + msg;
  card.style.display = 'block';
}

function setStatus(state) {
  const dot = document.getElementById('status-dot');
  const lbl = document.getElementById('status-label');
  dot.className = 'status-dot ' + (state === 'running' ? 'running' : state === 'error' ? 'error' : '');
  lbl.textContent = state === 'running' ? 'Analyzing...' : state === 'error' ? 'Error' : 'Ready';
}

/* ══ Populate all pages ══ */
function populateAllPages(data) {
  populateResults(data);
  populateProcesses(data);
  populateIOCs(data);
  populateTimeline(data);
  populateMitre(data);
  populateReport(data);
}

/* ── Results page ── */
function populateResults(data) {
  const ai = data.ai_detection || {};
  const iocs = data.iocs || {};
  const scan = data.malware_scan || {};
  const mem = data.memory_artifacts || {};

  const sev = ai.severity_score || 0;
  const sevEl = document.getElementById('sv-score');
  sevEl.textContent = sev.toFixed(1);
  sevEl.className = 'stat-num ' + (sev >= 7 ? 'red' : sev >= 4 ? 'amber' : '');

  document.getElementById('sv-threats').textContent = (ai.threats || []).length;
  document.getElementById('sv-iocs').textContent = iocs.total || 0;
  document.getElementById('sv-yara').textContent = scan.total_matches || 0;

  // Behavior grid
  const beh = ai.behavior_summary || {};
  const behGrid = document.getElementById('behavior-grid');
  behGrid.innerHTML = '<div class="beh-grid">' +
    Object.entries(beh).map(([k, v]) => `
      <div class="beh-item">
        <span class="beh-name">${k.replace(/_/g,' ').replace(/\b\w/g,c=>c.toUpperCase())}</span>
        <span class="beh-val ${v ? 'yes':'no'}">${v ? '✓ DETECTED' : '✗ Clear'}</span>
      </div>`).join('') +
    '</div>';

  // Dump meta
  const di = (mem.dump_info || {});
  const metaEl = document.getElementById('dump-meta');
  metaEl.innerHTML = `<table class="meta-table">
    <tr><td>FILE</td><td>${escHtml(di.path?.split(/[\\/]/).pop() || '—')}</td></tr>
    <tr><td>SIZE</td><td>${di.size_mb || 0} MB</td></tr>
    <tr><td>MD5</td><td>${di.md5 || '—'}</td></tr>
    <tr><td>SHA-256</td><td>${(di.sha256 || '—').slice(0,40)}...</td></tr>
    <tr><td>MODE</td><td>${di.volatility_mode ? 'Volatility 3 (Live)' : 'Simulation Mode'}</td></tr>
    <tr><td>PROCESSES</td><td>${mem.stats?.total_processes || 0}</td></tr>
    <tr><td>CONNECTIONS</td><td>${mem.stats?.total_connections || 0}</td></tr>
    <tr><td>INJECTIONS</td><td>${mem.stats?.total_injections || 0}</td></tr>
    <tr><td>ANALYZED</td><td>${new Date(di.analysis_time).toLocaleString()}</td></tr>
  </table>`;

  // Top threats
  const threatEl = document.getElementById('top-threats');
  const threats = (ai.threats || []).slice(0, 8);
  if (!threats.length) { threatEl.innerHTML = '<p class="muted">No threats detected.</p>'; return; }
  threatEl.innerHTML = threats.map(t => `
    <div class="threat-card ${t.severity}">
      <div class="threat-header">
        <div class="threat-proc">${escHtml(t.process)} <span class="muted">PID ${t.pid}</span></div>
        <div style="display:flex;align-items:center;gap:8px">
          <span class="risk-badge ${t.severity}">${t.severity.toUpperCase()}</span>
          <span class="threat-score">${t.combined_score.toFixed(0)}/100</span>
        </div>
      </div>
      <div class="threat-desc">${escHtml(t.description)}</div>
      <div class="threat-flags">
        ${(t.risk_flags||[]).slice(0,4).map(f=>`<div class="threat-flag">${escHtml(f)}</div>`).join('')}
      </div>
      ${t.cmdline ? `<div class="detail-cmdline" style="margin-top:8px">${escHtml(t.cmdline.slice(0,140))}...</div>` : ''}
    </div>`).join('');
}

/* ── Processes page ── */
function populateProcesses(data) {
  allProcesses = (data.processes?.analyzed_processes || []);
  renderProcessTable();
}

function renderProcessTable() {
  const search = document.getElementById('proc-search').value.toLowerCase();
  const filter = document.getElementById('proc-filter').value;
  let procs = allProcesses.filter(p => {
    const matchSearch = !search || p.name?.toLowerCase().includes(search) || String(p.pid).includes(search);
    const matchFilter = filter === 'all' || p.risk_level === filter;
    return matchSearch && matchFilter;
  });

  const tbody = document.getElementById('proc-tbody');
  tbody.innerHTML = procs.map(p => `
    <tr data-pid="${p.pid}">
      <td>${p.pid}</td>
      <td><b>${escHtml(p.name)}</b></td>
      <td>${p.ppid}</td>
      <td>${escHtml(p.parent_name || '—')}</td>
      <td>${p.threads}</td>
      <td>${p.handles}</td>
      <td>
        <div style="display:flex;align-items:center;gap:6px">
          <div style="width:50px;height:4px;background:var(--surface3);border-radius:2px;overflow:hidden">
            <div style="width:${p.risk_score}%;height:100%;background:${riskColor(p.risk_level)};border-radius:2px"></div>
          </div>
          ${p.risk_score}
        </div>
      </td>
      <td><span class="risk-badge ${p.risk_level}">${p.risk_level.toUpperCase()}</span></td>
      <td>${p.risk_flags?.length ? `<span class="flag-count">${p.risk_flags.length} flag${p.risk_flags.length>1?'s':''}</span>` : '—'}</td>
    </tr>`).join('');

  tbody.querySelectorAll('tr').forEach(row => {
    row.addEventListener('click', () => showProcessDetail(Number(row.dataset.pid)));
  });
}

function showProcessDetail(pid) {
  const proc = allProcesses.find(p => p.pid === pid);
  if (!proc) return;
  const card = document.getElementById('proc-detail-card');
  document.getElementById('proc-detail-title').textContent = `${proc.name} — PID ${proc.pid}`;
  document.getElementById('proc-detail-body').innerHTML = `
    <div class="detail-section">
      <h4>RISK FLAGS (${(proc.risk_flags||[]).length})</h4>
      ${(proc.risk_flags||[]).length ? proc.risk_flags.map(f=>`<div class="detail-flag">⚑ ${escHtml(f)}</div>`).join('') : '<div class="muted">No flags.</div>'}
      <h4 style="margin-top:12px">NETWORK CONNECTIONS</h4>
      ${(proc.network_activity||[]).length ? proc.network_activity.map(c=>`<div class="detail-conn">→ ${escHtml(c.remote||'')} [${c.proto}] ${c.state}</div>`).join('') : '<div class="muted">None.</div>'}
    </div>
    <div class="detail-section">
      <h4>COMMAND LINE</h4>
      <div class="detail-cmdline">${proc.cmdline ? escHtml(proc.cmdline) : '(none recorded)'}</div>
      <h4 style="margin-top:12px">DETAILS</h4>
      <table class="meta-table">
        <tr><td>OFFSET</td><td>${proc.offset || '—'}</td></tr>
        <tr><td>INJECTION</td><td>${proc.has_injection ? '<span style="color:var(--red)">YES — CODE INJECTED</span>' : 'No'}</td></tr>
        <tr><td>SESSION</td><td>${proc.session ?? '—'}</td></tr>
        <tr><td>RISK SCORE</td><td>${proc.risk_score}/100</td></tr>
        <tr><td>CREATE TIME</td><td>${proc.create_time ? new Date(proc.create_time).toLocaleString() : '—'}</td></tr>
      </table>
    </div>`;
  card.style.display = 'block';
  card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* ── IOCs page ── */
function populateIOCs(data) {
  allIOCs = (data.iocs?.iocs || []);
  renderIOCs('all');
}

function renderIOCs(filter) {
  const list = document.getElementById('ioc-list');
  const iocs = filter === 'all' ? allIOCs : allIOCs.filter(i => i.type === filter);
  if (!iocs.length) { list.innerHTML = '<p class="muted">No IOCs in this category.</p>'; return; }
  list.innerHTML = iocs.map(ioc => `
    <div class="ioc-item">
      <span class="ioc-type-badge">${ioc.type.replace('_',' ').toUpperCase()}</span>
      <div style="flex:1;min-width:0">
        <div class="ioc-value">${escHtml(ioc.value)}</div>
        ${ioc.context ? `<div class="ioc-ctx">${escHtml(ioc.context)}</div>` : ''}
      </div>
      <span class="ioc-sev" style="color:${sevColor(ioc.severity)}">${ioc.severity.toUpperCase()}</span>
    </div>`).join('');
}

/* ── Timeline page ── */
function populateTimeline(data) {
  const tl = data.timeline || {};
  const events = tl.events || [];
  const body = document.getElementById('timeline-body');
  document.getElementById('tl-duration').textContent = tl.attack_duration_estimate || '—';

  if (!events.length) { body.innerHTML = '<p class="muted">No timeline events reconstructed.</p>'; return; }

  const icons = {
    process_start: '⚙',
    code_injection: '💉',
    network_connection: '🌐',
    persistence: '🔒',
    command_execution: '⚡',
    mitre_technique: '🎯',
  };

  body.innerHTML = events.map(ev => `
    <div class="tl-event">
      <div class="tl-dot-wrap">
        <div class="tl-dot ${ev.severity}">${icons[ev.type] || '●'}</div>
      </div>
      <div class="tl-content">
        <div class="tl-time">${ev.relative_label || ''} · ${ev.type?.replace(/_/g,' ').toUpperCase()}</div>
        <div class="tl-title">${escHtml(ev.title)}</div>
        <div class="tl-detail">${escHtml(ev.detail || '')}</div>
      </div>
      <span class="risk-badge ${ev.severity}" style="margin-top:6px;flex-shrink:0">${ev.severity?.toUpperCase()}</span>
    </div>`).join('');
}

/* ── MITRE page ── */
function populateMitre(data) {
  const techniques = data.ai_detection?.mitre_techniques || [];
  const grid = document.getElementById('mitre-grid');
  if (!techniques.length) { grid.innerHTML = '<p class="muted">No MITRE techniques identified.</p>'; return; }
  grid.innerHTML = '<div class="mitre-grid">' + techniques.map(t => `
    <div class="mitre-card">
      <div class="mitre-id">${t.id}</div>
      <div class="mitre-name">${escHtml(t.name)}</div>
      <div class="mitre-tactic">${escHtml(t.tactic)}</div>
    </div>`).join('') + '</div>';
}

/* ── Report page ── */
function populateReport(data) {
  const jobId = currentJob;
  const btn = document.getElementById('download-btn');
  const waiting = document.getElementById('report-waiting');
  if (jobId && data.report_path) {
    btn.href = `${API}/api/report/${jobId}`;
    btn.style.display = 'inline-flex';
    waiting.style.display = 'none';
  }
}

/* ══ Helpers ══ */
function escHtml(str) {
  if (!str) return '';
  return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function riskColor(level) {
  return { critical:'var(--red)', high:'var(--amber)', medium:'var(--blue)', low:'var(--green)' }[level] || 'var(--text3)';
}
function sevColor(sev) {
  return { critical:'var(--red)', high:'var(--amber)', medium:'var(--blue)', low:'var(--green)' }[sev] || 'var(--text3)';
}

/* ══ Init ══ */
navigate('analyze');
