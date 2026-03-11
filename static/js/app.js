const API_BASE = 'http://localhost:8000';

const state = {
    summary: null,
    anomalies: [],
    clusters: [],
    filteredAnomalies: [],
    activeTab: 'dashboard',
    charts: {
        severity: null,
        attackType: null,
        pca: null
    },
    filters: {
        severities: ['ALL'],
        attackType: 'ALL',
        clusterId: 'ALL',
        minVotes: 1,
        search: ''
    },
    sort: {
        by: 'fused_score',
        dir: 'desc'
    },
    isPolling: false
};

// Colors
const colors = {
    primary: '#00d4ff',
    critical: '#ff4757',
    high: '#ffa502',
    medium: '#7bed9f',
    low: '#2ed573',
    surface: '#0f1629',
    text: '#e2e8f0',
    muted: '#94a3b8',
    border: '#1e2d4a'
};

Chart.defaults.color = colors.text;
Chart.defaults.font.family = 'Inter, sans-serif';

// --- Initialization ---
document.addEventListener('DOMContentLoaded', async () => {
    initNavigation();
    initUpload();
    initFilters();
    initModal();
    
    // Load from local storage if exists
    const storedSummary = localStorage.getItem('aiq_summary');
    if (storedSummary) {
        state.summary = JSON.parse(storedSummary);
        renderDashboard();
    }
    
    // Auto-fetch latest
    await checkApiStatus();
    if (!document.getElementById('offline-banner').classList.contains('hidden')) return;
    
    await fetchAllData();
});

// --- API Calls ---
async function checkApiStatus() {
    try {
        const res = await fetch(`${API_BASE}/health`, { method: 'GET' });
        if (res.ok) {
            setApiStatus(true);
            return true;
        }
    } catch (e) { }
    setApiStatus(false);
    return false;
}

function setApiStatus(isOnline) {
    const dot = document.getElementById('api-status-dot');
    const text = document.getElementById('api-status-text');
    const banner = document.getElementById('offline-banner');
    
    if (isOnline) {
        dot.className = 'status-dot green';
        text.textContent = 'Connected';
        banner.classList.add('hidden');
    } else {
        dot.className = 'status-dot red';
        text.textContent = 'Disconnected';
        banner.classList.remove('hidden');
    }
}

async function fetchAllData() {
    try {
        const fetchOpts = { cache: 'no-store' };
        const ts = Date.now();
        const sumRes = await fetch(`${API_BASE}/results/summary?t=${ts}`, fetchOpts);
        if (!sumRes.ok) return;
        const summary = await sumRes.json();
        
        state.summary = summary;
        localStorage.setItem('aiq_summary', JSON.stringify(summary));
        
        const [anomRes, clusRes] = await Promise.all([
            fetch(`${API_BASE}/results/anomalies?t=${ts}`, fetchOpts),
            fetch(`${API_BASE}/results/clusters?t=${ts}`, fetchOpts)
        ]);
        
        state.anomalies = await anomRes.json();
        state.clusters = await clusRes.json();
        
        renderDashboard();
        renderAnomalies();
        renderClusters();
    } catch (e) {
        console.warn("Failed to fetch initial data", e);
    }
}

// --- Navigation ---
function initNavigation() {
    document.querySelectorAll('.nav-link').forEach(link => {
        link.addEventListener('click', (e) => {
            const target = e.target.dataset.target;
            switchTab(target);
        });
    });
    
    document.querySelectorAll('.goto-analysis-btn').forEach(btn => {
        btn.addEventListener('click', () => switchTab('analysis'));
    });
    
    document.querySelectorAll('.goto-anomalies-btn').forEach(btn => {
        btn.addEventListener('click', () => switchTab('anomalies'));
    });
}

function switchTab(tabId) {
    document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
    document.querySelector(`.nav-link[data-target="${tabId}"]`).classList.add('active');
    
    const section = document.getElementById(tabId);
    if (section) {
        section.scrollIntoView({ behavior: 'smooth' });
    }
}

// Scrollspy behavior
window.addEventListener('scroll', () => {
    let current = '';
    const sections = document.querySelectorAll('.page-section');
    sections.forEach(sec => {
        const top = sec.offsetTop;
        // offset 200px to trigger slightly earlier
        if (window.scrollY >= (top - 200)) {
            current = sec.getAttribute('id');
        }
    });

    document.querySelectorAll('.nav-link').forEach(link => {
        link.classList.remove('active');
        if (link.dataset.target === current) {
            link.classList.add('active');
        }
    });
});

// --- Dashboard ---
function renderDashboard() {
    const sum = state.summary;
    if (!sum) return;
    
    document.getElementById('dashboard-empty').classList.add('hidden');
    document.getElementById('dashboard-content').classList.remove('hidden');
    
    // Stats
    animateValue(document.getElementById('stat-total-logs'), 0, sum.total_logs || 0, 1000);
    animateValue(document.getElementById('stat-total-anomalies'), 0, sum.total_anomalies || 0, 1000);
    animateValue(document.getElementById('stat-n-clusters'), 0, sum.n_clusters || 0, 1000);
    document.getElementById('stat-duration').textContent = formatDuration(sum.duration_seconds || 0);
    
    const anomElem = document.getElementById('stat-total-anomalies');
    if (sum.total_anomalies > 0) anomElem.classList.add('danger');
    
    document.getElementById('last-run-timestamp').textContent = sum.run_timestamp ? new Date(sum.run_timestamp).toLocaleString() : 'Just now';
    if (sum.run_timestamp) document.getElementById('analysis-last-run').textContent = `Last run: ${new Date(sum.run_timestamp).toLocaleString()}`;
    
    // Models
    const modelsContainer = document.getElementById('models-used-container');
    modelsContainer.innerHTML = '';
    const allModels = ['autoencoder', 'isolation_forest', 'ocsvm', 'lof'];
    const used = sum.models_used || [];
    allModels.forEach(m => {
        const div = document.createElement('div');
        const isActive = used.includes(m);
        div.className = `model-badge ${isActive ? 'active' : 'inactive'}`;
        div.innerHTML = `<span class="model-dot"></span><span>${formatModelName(m)}</span>`;
        modelsContainer.appendChild(div);
    });

    renderSeverityChart(sum.severity_breakdown || {});
    renderAttackChart(sum.attack_type_breakdown || {});
    renderDashboardTable();
}

function renderSeverityChart(data) {
    const ctx = document.getElementById('severityChart').getContext('2d');
    const labels = Object.keys(data);
    const vals = Object.values(data);
    
    if (state.charts.severity) state.charts.severity.destroy();
    
    state.charts.severity = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels,
            datasets: [{
                data: vals,
                backgroundColor: labels.map(l => getSevColor(l)),
                borderWidth: 1,
                borderColor: colors.surface
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right' }
            },
            cutout: '70%'
        }
    });
}

function renderAttackChart(data) {
    const ctx = document.getElementById('attackTypeChart').getContext('2d');
    const sorted = Object.entries(data).sort((a,b) => b[1] - a[1]).slice(0, 5);
    
    if (state.charts.attackType) state.charts.attackType.destroy();
    
    state.charts.attackType = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: sorted.map(d => d[0] === 'Unknown' ? 'Unclassified' : d[0]),
            datasets: [{
                label: 'Events',
                data: sorted.map(d => d[1]),
                backgroundColor: colors.primary,
                borderRadius: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { color: colors.border } },
                y: { grid: { display: false } }
            }
        }
    });
}

function renderDashboardTable() {
    const tbody = document.querySelector('#dashboard-anomalies-table tbody');
    tbody.innerHTML = '';
    
    if (!state.anomalies || state.anomalies.length === 0) return;
    
    const top10 = [...state.anomalies].sort((a,b) => b.fused_score - a.fused_score).slice(0, 10);
    
    top10.forEach(a => {
        const tr = document.createElement('tr');
        const safePath = escapeHtml(a.log.url_path);
        tr.innerHTML = `
            <td><span class="sev-pill ${a.severity}">${a.severity}</span></td>
            <td>${escapeHtml(a.attack_type === 'Unknown' ? 'Unclassified' : a.attack_type)}</td>
            <td class="monotext">${escapeHtml(a.log.source_ip || '-')}</td>
            <td class="trunc-path" title="${safePath}">${safePath || '-'}</td>
            <td class="monotext">${a.fused_score.toFixed(3)}</td>
            <td>${a.vote_count}/4</td>
        `;
        tr.addEventListener('click', () => openModal(a.row_index));
        tbody.appendChild(tr);
    });
}

// --- Analysis Section (Upload & Live) ---
function initUpload() {
    const dropZone = document.getElementById('drop-zone');
    const input = document.getElementById('file-input');
    const runBtn = document.getElementById('run-analysis-btn');
    const fileInfo = document.getElementById('file-info');
    let selectedFile = null;

    dropZone.addEventListener('click', () => input.click());
    dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.style.borderColor = colors.text; });
    dropZone.addEventListener('dragleave', () => dropZone.style.borderColor = colors.primary);
    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.style.borderColor = colors.primary;
        if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
    });
    
    input.addEventListener('change', () => {
        if (input.files.length) handleFile(input.files[0]);
    });
    
    function handleFile(f) {
        selectedFile = f;
        document.getElementById('file-name').textContent = f.name;
        document.getElementById('file-size').textContent = (f.size / (1024*1024)).toFixed(2) + ' MB';
        fileInfo.classList.remove('hidden');
        runBtn.disabled = false;
    }
    
    runBtn.addEventListener('click', () => {
        if (!selectedFile) return;
        startAnalysis(selectedFile);
    });
}

let pipelineTimer;
async function startAnalysis(file) {
    document.getElementById('analysis-idle').classList.add('hidden');
    document.getElementById('analysis-running').classList.remove('hidden');
    document.getElementById('success-banner').classList.add('hidden');
    
    // Reset timeline UI
    for (let i=1; i<=7; i++) {
        const s = document.getElementById(`stage-${i}`);
        s.className = 'timeline-stage waiting';
        s.querySelector('.stage-circle').innerHTML = i;
    }
    
    let timerStart = Date.now();
    pipelineTimer = setInterval(() => {
        document.getElementById('live-time').textContent = Math.floor((Date.now() - timerStart)/1000);
    }, 1000);
    
    // Simulating sequence for UI feedback
    const simSteps = [
        {id: 1, duration: 2000}, {id: 2, duration: 4000}, 
        {id: 3, duration: 8000}, {id: 4, duration: 10000}, {id: 5, duration: 12000}
    ];
    
    let currentSimObj = null;
    simSteps.forEach(step => {
        setTimeout(() => {
            if(!state.isPolling) return; // if finished already
            if (currentSimObj) completeStage(currentSimObj.id);
            activateStage(step.id);
            currentSimObj = step;
        }, step.duration);
    });

    state.isPolling = true;
    
    const formData = new FormData();
    formData.append('file', file);
    formData.append('no_llm', document.getElementById('llm-toggle').checked ? '0' : '1');
    
    try {
        const response = await fetch(`${API_BASE}/analyze`, {
            method: 'POST',
            body: formData
        });
        
        state.isPolling = false;
        clearInterval(pipelineTimer);
        
        if (response.ok) {
            const result = await response.json();
            // Complete all stages instantly
            for (let i=1; i<=7; i++) completeStage(i);
            
            document.getElementById('success-anom-count').textContent = result.meta.total_anomalies;
            document.getElementById('success-duration').textContent = result.meta.duration_seconds;
            document.getElementById('success-banner').classList.remove('hidden');
            
            showToast(`Analysis completed successfully in ${result.meta.duration_seconds}s`, 'success');
            
            // Re-fetch all fresh data
            await fetchAllData();
            
            setTimeout(() => {
                switchTab('dashboard');
                document.getElementById('analysis-idle').classList.remove('hidden');
                document.getElementById('analysis-running').classList.add('hidden');
            }, 3000);
            
        } else {
            const err = await response.json();
            failStage(currentSimObj ? currentSimObj.id : 1);
            showToast(err.error || 'Server error occurred', 'error');
            document.getElementById('analysis-idle').classList.remove('hidden');
            document.getElementById('analysis-running').classList.add('hidden');
        }
    } catch (e) {
        state.isPolling = false;
        clearInterval(pipelineTimer);
        failStage(currentSimObj ? currentSimObj.id : 1);
        showToast('Network error while connecting to server', 'error');
    }
}

function activateStage(id) {
    const el = document.getElementById(`stage-${id}`);
    if(el) el.className = 'timeline-stage active';
}
function completeStage(id) {
    const el = document.getElementById(`stage-${id}`);
    if(el) {
        el.className = 'timeline-stage complete';
        el.querySelector('.stage-circle').innerHTML = '✓';
    }
}
function failStage(id) {
    const el = document.getElementById(`stage-${id}`);
    if(el) {
        el.className = 'timeline-stage complete';
        el.querySelector('.stage-circle').innerHTML = '✗';
        el.querySelector('.stage-circle').style.background = colors.critical;
        el.querySelector('.stage-circle').style.borderColor = colors.critical;
    }
}

// --- Anomalies Explorer ---
function initFilters() {
    // Severity pills
    document.querySelectorAll('#severity-filters .pill').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const val = e.target.dataset.val;
            if (val === 'ALL') {
                state.filters.severities = ['ALL'];
                document.querySelectorAll('#severity-filters .pill').forEach(p => p.classList.remove('active'));
                e.target.classList.add('active');
            } else {
                const allPill = document.querySelector('#severity-filters .pill[data-val="ALL"]');
                allPill.classList.remove('active');
                
                if (state.filters.severities.includes('ALL')) state.filters.severities = [];
                
                if (state.filters.severities.includes(val)) {
                    state.filters.severities = state.filters.severities.filter(v => v !== val);
                    e.target.classList.remove('active');
                } else {
                    state.filters.severities.push(val);
                    e.target.classList.add('active');
                }
                
                if (state.filters.severities.length === 0) {
                    state.filters.severities = ['ALL'];
                    allPill.classList.add('active');
                }
            }
            applyFilters();
        });
    });
    
    document.getElementById('attack-type-filter').addEventListener('change', (e) => {
        state.filters.attackType = e.target.value; applyFilters();
    });
    
    document.getElementById('cluster-filter').addEventListener('change', (e) => {
        state.filters.clusterId = e.target.value; applyFilters();
    });
    
    document.getElementById('vote-filter').addEventListener('input', (e) => {
        document.getElementById('vote-count-label').textContent = e.target.value;
        state.filters.minVotes = parseInt(e.target.value);
        applyFilters();
    });
    
    document.getElementById('anomaly-search').addEventListener('input', (e) => {
        state.filters.search = e.target.value.toLowerCase();
        applyFilters();
    });
    
    document.getElementById('sort-by').addEventListener('change', (e) => {
        state.sort.by = e.target.value; applyFilters();
    });
    
    document.getElementById('sort-order').addEventListener('click', (e) => {
        state.sort.dir = state.sort.dir === 'desc' ? 'asc' : 'desc';
        e.target.textContent = state.sort.dir === 'desc' ? '↓' : '↑';
        applyFilters();
    });
    
    document.getElementById('export-csv-btn').addEventListener('click', exportFilteredCsv);
}

function updateFilterDropdowns() {
    const atSelect = document.getElementById('attack-type-filter');
    const clSelect = document.getElementById('cluster-filter');
    
    const types = new Set(state.anomalies.map(a => a.attack_type));
    const clusters = new Set(state.anomalies.map(a => a.cluster_id));
    
    // Attack types
    atSelect.innerHTML = '<option value="ALL">All Attack Types</option>';
    Array.from(types).sort().forEach(t => {
        atSelect.innerHTML += `<option value="${t}">${t}</option>`;
    });
    
    // Clusters
    clSelect.innerHTML = '<option value="ALL">All Clusters</option>';
    Array.from(clusters).sort((a,b) => a-b).forEach(c => {
        clSelect.innerHTML += `<option value="${c}">${c === -1 ? '-1 (Noise)' : c}</option>`;
    });
}

function applyFilters() {
    let filtered = state.anomalies.filter(a => {
        // Severity
        if (!state.filters.severities.includes('ALL') && !state.filters.severities.includes(a.severity)) return false;
        // Attack
        if (state.filters.attackType !== 'ALL' && a.attack_type !== state.filters.attackType) return false;
        // Cluster
        if (state.filters.clusterId !== 'ALL' && String(a.cluster_id) !== state.filters.clusterId) return false;
        // Votes
        if (a.vote_count < state.filters.minVotes) return false;
        // Search
        if (state.filters.search) {
            const search = state.filters.search;
            const text = `${a.log.source_ip || ''} ${a.log.url_path || ''} ${a.attack_type || ''}`.toLowerCase();
            if (!text.includes(search)) return false;
        }
        return true;
    });
    
    // Sort
    const dir = state.sort.dir === 'desc' ? -1 : 1;
    filtered.sort((a,b) => {
        let valA = a[state.sort.by] || 0;
        let valB = b[state.sort.by] || 0;
        if (typeof valA === 'string') return valA.localeCompare(valB) * dir;
        return (valA - valB) * dir;
    });
    
    state.filteredAnomalies = filtered;
    
    document.getElementById('showing-text').textContent = `Showing ${filtered.length} of ${state.anomalies.length}`;
    
    const tbody = document.querySelector('#main-anomalies-table tbody');
    tbody.innerHTML = '';
    
    filtered.forEach((a, index) => {
        const tr = document.createElement('tr');
        tr.className = `row-${a.severity}`;
        
        let path = escapeHtml(a.log.url_path || '-');
        if (path.length > 60) path = path.substring(0, 60) + '...';
        
        let modelsHtml = ['autoencoder', 'isolation_forest', 'ocsvm', 'lof'].map(m => {
            const flagged = a.model_flags[m];
            const shortName = m === 'isolation_forest' ? 'IF' : m === 'autoencoder' ? 'AE' : m.toUpperCase();
            return `<span class="mini-mb ${flagged ? 'active' : ''}">${shortName}</span>`;
        }).join('');
        
        tr.innerHTML = `
            <td>${index + 1}</td>
            <td><span class="sev-pill ${a.severity}">${a.severity}</span></td>
            <td>${escapeHtml(a.attack_type)}</td>
            <td class="monotext">${escapeHtml(a.log.source_ip || '-')}</td>
            <td class="trunc-path" title="${escapeHtml(a.log.url_path)}">${path}</td>
            <td class="fused-score-cell">
                <div class="score-bar-bg"><div class="score-bar-fill" style="width: ${a.fused_score * 100}%"></div></div>
                ${a.fused_score.toFixed(3)}
            </td>
            <td>
                <div class="vote-dots">
                    ${[1,2,3,4].map(v => `<div class="v-dot ${v <= a.vote_count ? 'filled' : ''}"></div>`).join('')}
                </div>
            </td>
            <td><div class="mini-model-badges">${modelsHtml}</div></td>
            <td><button class="btn outline-btn small-btn">Details</button></td>
        `;
        tr.addEventListener('click', () => openModal(a.row_index));
        tbody.appendChild(tr);
    });
}

function renderAnomalies() {
    updateFilterDropdowns();
    applyFilters();
}

function exportFilteredCsv() {
    if (state.filteredAnomalies.length === 0) return showToast('No anomalies to export', 'warning');
    
    const fields = ['row_index', 'severity', 'attack_type', 'fused_score', 'vote_count', 'cluster_id'];
    const logFields = ['log.source_ip', 'log.url_path', 'log.http_method', 'log.status_code', 'log.user_agent'];
    
    let csv = [...fields, ...logFields].join(',') + '\n';
    
    state.filteredAnomalies.forEach(a => {
        const row = [
            a.row_index, a.severity, `"${a.attack_type}"`, a.fused_score, a.vote_count, a.cluster_id,
            a.log.source_ip, `"${a.log.url_path || ''}"`, a.log.http_method, a.log.status_code, `"${(a.log.user_agent || '').replace(/"/g, '""')}"`
        ];
        csv += row.join(',') + '\n';
    });
    
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `anomalies_export_${Date.now()}.csv`;
    a.click();
    window.URL.revokeObjectURL(url);
}

// --- Clusters ---
function renderClusters() {
    const grid = document.getElementById('cluster-grid');
    const noiseGrid = document.getElementById('noise-cluster-grid');
    const noiseTitle = document.getElementById('noise-title');
    
    grid.innerHTML = '';
    noiseGrid.innerHTML = '';
    
    if (!state.clusters || state.clusters.length === 0) return;
    
    const validClusters = state.clusters.filter(c => c.cluster_id !== -1).sort((a,b) => b.size - a.size);
    const noiseCluster = state.clusters.find(c => c.cluster_id === -1);
    
    validClusters.forEach(c => grid.appendChild(createClusterCard(c)));
    
    if (noiseCluster) {
        noiseTitle.classList.remove('hidden');
        noiseGrid.appendChild(createClusterCard(noiseCluster, true));
    } else {
        noiseTitle.classList.add('hidden');
    }
    
    // Render PCA
    renderPCA();
}

function createClusterCard(c, isNoise=false) {
    const div = document.createElement('div');
    div.className = 'cluster-card';
    const conf = Math.round((c.confidence || 0) * 100);
    
    div.innerHTML = `
        <div class="cluster-header">
            <div>
                <div class="c-id-pill">Cluster #${c.cluster_id}</div>
                <div class="c-title">${escapeHtml(c.attack_type || 'Unknown')}</div>
            </div>
            <span class="sev-pill ${c.severity || 'Unknown'}">${c.severity || 'Unknown'}</span>
        </div>
        ${!isNoise ? `
        <div class="conf-bar-thin"><div class="fill" style="width: ${conf}%"></div></div>
        ` : ''}
        
        <div class="cluster-body">
            <div class="stat-chips">
                <div class="chip"><span class="chip-l">Logs</span><span class="chip-v">${c.size}</span></div>
                <div class="chip"><span class="chip-l">Failure Rate</span><span class="chip-v">${(c.failure_rate*100).toFixed(1)}%</span></div>
                <div class="chip"><span class="chip-l">Avg Response</span><span class="chip-v">${c.mean_response_time_ms ? c.mean_response_time_ms.toFixed(0) : 0}ms</span></div>
            </div>
            
            <div class="chip-l" style="margin-bottom:4px">Top IPs</div>
            <div class="code-block" style="padding: 8px">${escapeHtml((c.top_source_ips || []).join(', '))}</div>
            
            ${c.common_pattern && c.common_pattern !== 'N/A' && c.common_pattern !== 'Error' ? `
                <div class="chip-l" style="margin-bottom:4px">Common Pattern</div>
                <div class="code-block cyan-border">${escapeHtml(c.common_pattern)}</div>
            ` : ''}
            
            ${c.reasoning && c.reasoning !== 'LLM skipped: No OPENAI_API_KEY' ? `
                <button class="collapse-trigger" onclick="this.nextElementSibling.classList.toggle('hidden')">
                    ▶ Show AI Reasoning
                </button>
                <blockquote class="reasoning-block hidden">${escapeHtml(c.reasoning)}</blockquote>
            ` : ''}
            
            <button class="collapse-trigger mt-4" style="margin-top:16px" onclick="this.nextElementSibling.classList.toggle('hidden')">
                ▶ Show Representative Logs
            </button>
            <div class="code-block hidden">
                ${(c.representative_logs || []).map(l => `<span class="log-line">${escapeHtml(l.http_method)} ${escapeHtml(l.url_path)} ${escapeHtml(l.query_string ? '?'+l.query_string : '')} [${escapeHtml(l.status_code)}]</span>`).join('')}
            </div>
        </div>
        
        <div class="cluster-footer">
            <button class="btn outline-btn full-width" data-cid="${c.cluster_id}">View Anomalies in Cluster</button>
        </div>
    `;
    
    div.querySelector('.cluster-footer button').addEventListener('click', (e) => {
        const cid = e.target.dataset.cid;
        document.getElementById('cluster-filter').value = cid;
        state.filters.clusterId = cid;
        switchTab('anomalies');
        applyFilters();
    });
    
    return div;
}

function renderPCA() {
    if (!state.anomalies || state.anomalies.length === 0) return;
    const ctx = document.getElementById('pcaChart').getContext('2d');
    
    if (state.charts.pca) state.charts.pca.destroy();
    
    const datasets = [];
    state.clusters.forEach(c => {
        const pts = state.anomalies.filter(a => a.cluster_id === c.cluster_id).map(a => ({
            x: a.pca_x, y: a.pca_y, anom: a
        }));
        if(pts.length === 0) return;
        
        datasets.push({
            label: c.cluster_id === -1 ? 'Noise' : `Cluster ${c.cluster_id} (${c.attack_type})`,
            data: pts,
            backgroundColor: c.cluster_id === -1 ? 'rgba(255,255,255,0.2)' : getSevColor(c.severity),
            pointRadius: 4,
            pointHoverRadius: 8
        });
    });
    
    state.charts.pca = new Chart(ctx, {
        type: 'scatter',
        data: { datasets },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                tooltip: {
                    callbacks: {
                        label: (ctx) => `Score: ${ctx.raw.anom.fused_score.toFixed(3)} | IP: ${ctx.raw.anom.log.source_ip}`
                    }
                },
                legend: { position: 'right', labels: { boxWidth: 10 } }
            },
            scales: {
                x: { grid: { color: colors.border } },
                y: { grid: { color: colors.border } }
            },
            onClick: (e, elements) => {
                if (elements.length > 0) {
                    const el = elements[0];
                    const anom = datasets[el.datasetIndex].data[el.index].anom;
                    openModal(anom.row_index);
                }
            }
        }
    });
}

// --- Modal ---
let currentModalIndex = 0;

function initModal() {
    const modal = document.getElementById('anomaly-modal');
    document.querySelector('.close-modal').addEventListener('click', () => modal.classList.add('hidden'));
    
    document.getElementById('modal-prev').addEventListener('click', () => {
        const list = state.filteredAnomalies;
        currentModalIndex = (currentModalIndex - 1 + list.length) % list.length;
        populateModal(list[currentModalIndex]);
    });
    
    document.getElementById('modal-next').addEventListener('click', () => {
        const list = state.filteredAnomalies;
        currentModalIndex = (currentModalIndex + 1) % list.length;
        populateModal(list[currentModalIndex]);
    });
    
    document.getElementById('modal-goto-cluster').addEventListener('click', () => {
        modal.classList.add('hidden');
        switchTab('clusters');
    });
}

function openModal(rowIndex) {
    const list = state.filteredAnomalies;
    const index = list.findIndex(a => a.row_index === rowIndex);
    if(index === -1) return; // shouldn't happen
    
    currentModalIndex = index;
    populateModal(list[index]);
    document.getElementById('anomaly-modal').classList.remove('hidden');
}

function populateModal(a) {
    document.getElementById('modal-idx').textContent = `[Row #${a.row_index}]`;
    
    // Log Details
    document.getElementById('modal-method').textContent = a.log.http_method || 'UNKNOWN';
    const stEl = document.getElementById('modal-status');
    stEl.textContent = a.log.status_code || '-';
    stEl.className = `status-badge ${String(a.log.status_code).startsWith('2') ? 'b200' : String(a.log.status_code).startsWith('4') ? 'b400' : 'b500'}`;
    
    document.getElementById('modal-time').textContent = a.log.log_timestamp || '-';
    document.getElementById('modal-ip').textContent = a.log.source_ip || '-';
    
    // Highlight logic
    let fullUrl = `${a.log.url_path || ''}${a.log.query_string ? '?' + a.log.query_string : ''}`;
    let safeUrl = escapeHtml(fullUrl);
    safeUrl = safeUrl.replace(/(union|select|insert|&lt;script&gt;|javascript:|etc\/passwd|\.\.\/|\.\.\\)/gi, match => `<span class="text-danger">${match}</span>`);
    document.getElementById('modal-url').innerHTML = safeUrl;
    
    document.getElementById('modal-ua').textContent = a.log.user_agent || '-';
    document.getElementById('modal-bytes').textContent = a.log.bytes_transferred || '0';
    document.getElementById('modal-resp').textContent = (a.log.response_time_ms || 0) + 'ms';
    
    // Detection
    if (a.is_critical) {
        document.getElementById('modal-iscritical').classList.remove('hidden');
    } else {
        document.getElementById('modal-iscritical').classList.add('hidden');
    }
    
    document.getElementById('modal-fused').textContent = a.fused_score.toFixed(3);
    document.getElementById('modal-votes').innerHTML = `<span style="color:var(--primary)">${a.vote_count}</span> out of 4 models triggered`;
    
    const barsContainer = document.getElementById('modal-model-bars');
    barsContainer.innerHTML = '';
    ['autoencoder', 'isolation_forest', 'ocsvm', 'lof'].forEach(m => {
        const flag = a.model_flags[m];
        const sc = Math.min((a.model_scores[m] || 0) * 10, 100); // scaled visual representation
        barsContainer.innerHTML += `
            <div class="m-bar-row">
                <div class="m-bar-label"><span>${formatModelName(m)}</span> <span>${flag ? 'FLAGGED' : 'CLEAN'}</span></div>
                <div class="m-bar-bg"><div class="m-bar-fill ${flag ? 'active' : ''}" style="width: ${flag ? Math.max(sc, 50) : sc}%"></div></div>
            </div>
        `;
    });
    
    // LLM
    document.getElementById('modal-attack-type').textContent = a.attack_type;
    const sevBadge = document.getElementById('modal-sev-badge');
    sevBadge.className = `sev-pill ${a.severity}`;
    sevBadge.textContent = a.severity;
    
    const conf = Math.round((a.confidence || 0) * 100);
    document.getElementById('modal-conf').textContent = conf;
    document.getElementById('modal-conf-fill').style.width = conf + '%';
    
    const clMapped = state.clusters.find(c => c.cluster_id === a.cluster_id) || {};
    
    document.getElementById('modal-reasoning').textContent = clMapped.reasoning || 'No reasoning available for this point.';
    document.getElementById('modal-pattern').textContent = clMapped.common_pattern || 'N/A';
}


// --- Utilities ---
function escapeHtml(unsafe) {
    if (unsafe === null || unsafe === undefined) return '';
    return String(unsafe)
         .replace(/&/g, "&amp;")
         .replace(/</g, "&lt;")
         .replace(/>/g, "&gt;")
         .replace(/"/g, "&quot;")
         .replace(/'/g, "&#039;");
}

function getSevColor(sev) {
    switch(sev) {
        case 'Critical': return colors.critical;
        case 'High': return colors.high;
        case 'Medium': return colors.medium;
        case 'Low': return colors.low;
        default: return '#555';
    }
}

function formatModelName(s) {
    if (s === 'autoencoder') return 'Autoencoder';
    if (s === 'isolation_forest') return 'Isolation Forest';
    if (s === 'ocsvm') return 'One-Class SVM';
    if (s === 'lof') return 'Local Outlier Factor';
    return s;
}

function formatDuration(sec) {
    if (sec < 60) return sec.toFixed(1) + 's';
    return `${Math.floor(sec/60)}m ${(sec%60).toFixed(0)}s`;
}

function showToast(msg, type='info') {
    const container = document.getElementById('toast-container');
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    t.innerHTML = `${msg} <div class="toast-prog"></div>`;
    container.appendChild(t);
    setTimeout(() => {
        t.style.animation = 'slideOut 0.3s forwards';
        setTimeout(() => t.remove(), 300);
    }, 4000);
}

function animateValue(obj, start, end, duration) {
    if(!obj) return;
    let startTimestamp = null;
    const step = (timestamp) => {
        if (!startTimestamp) startTimestamp = timestamp;
        const progress = Math.min((timestamp - startTimestamp) / duration, 1);
        obj.innerHTML = Math.floor(progress * (end - start) + start).toLocaleString();
        if (progress < 1) {
            window.requestAnimationFrame(step);
        }
    };
    window.requestAnimationFrame(step);
}
