// Sample Email Presets
const PRESETS = {
  'phish-bank': {
    subject: "URGENT: Your Chase-Bank Account Has Been Suspended!",
    sender: "security-alert@chase-online-verify.xyz",
    body: "Dear customer, We detected unauthorized login attempts on your account. To unlock your access immediately, verify your credentials here: http://192.168.1.105/login.php?user=verify. Failure to verify within 24 hours will result in permanent account termination!"
  },
  'phish-password': {
    subject: "Security Notification: Office Email Password Expiry Warning",
    sender: "admin-support@sec-verify-app.com",
    body: "Your office network password will expire today. Please click http://sec-verify-app.com/signin?user=customer@account.com to keep your current password and prevent email service interruption!"
  },
  'phish-crypto': {
    subject: "Crypto Wallet Alert: KYC Verification Required Immediately",
    sender: "no-reply@binance-verify-key.xyz",
    body: "New regulatory guidelines require immediate identity re-verification. Re-sync your private keys at http://bit.ly/3x89201 to unlock wallet withdrawals and restore full account access."
  },
  'safe-sprint': {
    subject: "Project Status Sync - Sprint Review Agenda",
    sender: "alex.smith@company.com",
    body: "Hi team, attached is the agenda for our weekly sprint review. Please take a look at the slide deck here: https://docs.google.com/document/d/1A2b3C4d5E6f7G8h9I0j/edit. See you all at 2 PM."
  },
  'safe-newsletter': {
    subject: "Weekly Tech Newsletter: Innovations in AI",
    sender: "newsletter@techdigest.io",
    body: "Here are this week's top stories in software engineering and cloud computing. Read full articles on our portal: https://company.com/portal/dashboard."
  }
};

let currentDatasetPage = 1;
let datasetFilter = 'all';
let datasetSearchQuery = '';
let activeModalRecord = null;
let chartInstance = null;

// Initialize on DOM Load
document.addEventListener('DOMContentLoaded', () => {
  initTabs();
  fetchMetrics();
  fetchDataset();
});

// TAB SWITCHING
function initTabs() {
  const navBtns = document.querySelectorAll('.nav-btn');
  const panes = document.querySelectorAll('.tab-pane');

  navBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      const tabId = btn.getAttribute('data-tab');

      navBtns.forEach(b => b.classList.remove('active'));
      panes.forEach(p => p.classList.remove('active'));

      btn.classList.add('active');
      document.getElementById(tabId).classList.add('active');

      if (tabId === 'tab-metrics') {
        fetchMetrics();
      } else if (tabId === 'tab-dataset') {
        fetchDataset();
      }
    });
  });
}

// PRESETS LOADER
function loadPreset(key) {
  const preset = PRESETS[key];
  if (!preset) return;

  document.getElementById('email-subject').value = preset.subject;
  document.getElementById('email-sender').value = preset.sender;
  document.getElementById('email-body').value = preset.body;

  // Auto trigger analysis
  analyzeEmail();
}

function clearForm() {
  document.getElementById('email-form').reset();
  document.getElementById('results-empty').classList.remove('hidden');
  document.getElementById('results-content').classList.add('hidden');
}

// ANALYZE EMAIL API CALL
async function analyzeEmail(event) {
  if (event) event.preventDefault();

  const subject = document.getElementById('email-subject').value;
  const sender = document.getElementById('email-sender').value;
  const body = document.getElementById('email-body').value;

  if (!body.trim()) {
    alert("Please enter email body text to analyze.");
    return;
  }

  const btn = document.getElementById('btn-analyze');
  btn.innerHTML = `<span class="spinner"></span> Scanning...`;
  btn.disabled = true;

  try {
    const response = await fetch('/api/predict', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subject, sender, body })
    });

    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Analysis failed");

    renderResults(data);
  } catch (err) {
    alert("Error analyzing email: " + err.message);
  } finally {
    btn.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Scan & Classify Email`;
    btn.disabled = false;
  }
}

// RENDER ANALYSIS RESULTS
function renderResults(data) {
  document.getElementById('results-empty').classList.add('hidden');
  document.getElementById('results-content').classList.remove('hidden');

  const verdictBanner = document.getElementById('verdict-banner');
  const verdictBadge = document.getElementById('verdict-badge');
  const verdictConfidence = document.getElementById('verdict-confidence');

  if (data.is_phishing) {
    verdictBanner.className = 'verdict-banner phish-banner';
    verdictBadge.textContent = '🚨 PHISHING EMAIL DETECTED';
    verdictConfidence.textContent = `Confidence: ${data.confidence_score}%`;
  } else {
    verdictBanner.className = 'verdict-banner safe-banner';
    verdictBadge.textContent = '✅ LEGITIMATE (SAFE) EMAIL';
    verdictConfidence.textContent = `Confidence: ${data.confidence_score}%`;
  }

  // Gauge animation
  const riskVal = document.getElementById('risk-val');
  const gaugeFill = document.getElementById('gauge-fill');
  const riskScore = data.risk_score;

  riskVal.textContent = `${riskScore}%`;
  const circumference = 264; // 2 * pi * 42
  const offset = circumference - (riskScore / 100) * circumference;
  gaugeFill.style.strokeDashoffset = offset;

  if (riskScore > 70) {
    gaugeFill.style.stroke = '#ff2a85';
  } else if (riskScore > 35) {
    gaugeFill.style.stroke = '#f59e0b';
  } else {
    gaugeFill.style.stroke = '#10b981';
  }

  document.getElementById('risk-level-tag').textContent = data.risk_level;
  document.getElementById('risk-level-tag').style.color = data.is_phishing ? '#ff2a85' : '#10b981';
  document.getElementById('phish-prob-tag').textContent = `${(data.phishing_probability * 100).toFixed(1)}%`;
  document.getElementById('safe-prob-tag').textContent = `${(data.safe_probability * 100).toFixed(1)}%`;

  // Threat Indicators List
  const threatList = document.getElementById('threat-list');
  threatList.innerHTML = '';
  if (data.threat_indicators && data.threat_indicators.length > 0) {
    data.threat_indicators.forEach(ind => {
      const li = document.createElement('li');
      li.className = 'threat-item';
      li.textContent = `⚠️ ${ind}`;
      threatList.appendChild(li);
    });
  } else {
    threatList.innerHTML = `<li class="none-detected">✔ No suspicious URL or phishing threat indicators detected.</li>`;
  }

  // Detected URLs Chips
  const urlCountVal = document.getElementById('url-count-val');
  const urlChips = document.getElementById('url-chips');
  urlCountVal.textContent = data.detected_urls.length;
  urlChips.innerHTML = '';

  if (data.detected_urls && data.detected_urls.length > 0) {
    data.detected_urls.forEach(url => {
      const span = document.createElement('span');
      span.className = 'url-chip';
      span.textContent = url;
      urlChips.appendChild(span);
    });
  } else {
    urlChips.innerHTML = `<span class="no-urls">No URLs found in email body.</span>`;
  }
}

// FETCH METRICS & CONFUSION MATRIX
async function fetchMetrics() {
  try {
    const response = await fetch('/api/metrics');
    const data = await response.json();

    document.getElementById('metric-acc').textContent = `${(data.accuracy * 100).toFixed(1)}%`;
    document.getElementById('metric-prec').textContent = `${(data.precision * 100).toFixed(1)}%`;
    document.getElementById('metric-rec').textContent = `${(data.recall * 100).toFixed(1)}%`;
    document.getElementById('metric-f1').textContent = `${(data.f1_score * 100).toFixed(1)}%`;

    // Confusion Matrix Counts
    const cm = data.confusion_matrix;
    document.getElementById('cm-tn').textContent = cm.tn;
    document.getElementById('cm-fp').textContent = cm.fp;
    document.getElementById('cm-fn').textContent = cm.fn;
    document.getElementById('cm-tp').textContent = cm.tp;
    document.getElementById('cm-total').textContent = data.total_test_samples;

    // Top Features
    renderTopFeatures(data.top_features);

    // Chart Comparison
    renderModelChart(data.model_comparison);
  } catch (err) {
    console.error("Failed to load metrics:", err);
  }
}

// RENDER TOP PREDICTIVE FEATURES
function renderTopFeatures(features) {
  const container = document.getElementById('top-features-container');
  container.innerHTML = '';

  if (!features || features.length === 0) {
    container.innerHTML = `<p class="no-urls">No feature importances extracted.</p>`;
    return;
  }

  const maxVal = Math.max(...features.map(f => f.importance));

  features.slice(0, 8).forEach(f => {
    const pct = ((f.importance / maxVal) * 100).toFixed(0);
    const item = document.createElement('div');
    item.className = 'feat-item';
    item.innerHTML = `
      <span class="feat-name">${f.feature}</span>
      <div class="feat-bar-bg">
        <div class="feat-bar-fill" style="width: ${pct}%"></div>
      </div>
      <span class="feat-val">${f.importance}</span>
    `;
    container.appendChild(item);
  });
}

// RENDER CHART.JS MODEL COMPARISON
function renderModelChart(comparisonData) {
  const ctx = document.getElementById('modelComparisonChart').getContext('2d');
  if (chartInstance) chartInstance.destroy();

  const labels = Object.keys(comparisonData);
  const accuracies = labels.map(l => (comparisonData[l].accuracy * 100).toFixed(1));
  const f1Scores = labels.map(l => (comparisonData[l].f1_score * 100).toFixed(1));

  chartInstance = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: labels,
      datasets: [
        {
          label: 'Accuracy (%)',
          data: accuracies,
          backgroundColor: 'rgba(0, 242, 254, 0.7)',
          borderColor: '#00f2fe',
          borderWidth: 1
        },
        {
          label: 'F1-Score (%)',
          data: f1Scores,
          backgroundColor: 'rgba(112, 0, 255, 0.7)',
          borderColor: '#7000ff',
          borderWidth: 1
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: {
          min: 80,
          max: 100,
          ticks: { color: '#9ca3af' },
          grid: { color: 'rgba(255, 255, 255, 0.05)' }
        },
        x: {
          ticks: { color: '#f3f4f6' },
          grid: { display: false }
        }
      },
      plugins: {
        legend: { labels: { color: '#f3f4f6' } }
      }
    }
  });
}

// DATASET INSPECTOR API
async function fetchDataset() {
  const tbody = document.getElementById('dataset-tbody');
  tbody.innerHTML = `<tr><td colspan="5" class="loading-td">Loading dataset...</td></tr>`;

  try {
    let url = `/api/dataset?page=${currentDatasetPage}&limit=10`;
    if (datasetFilter !== 'all') url += `&label=${datasetFilter}`;
    if (datasetSearchQuery) url += `&search=${encodeURIComponent(datasetSearchQuery)}`;

    const response = await fetch(url);
    const data = await response.json();

    tbody.innerHTML = '';
    if (data.records.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;">No matching records found.</td></tr>`;
      return;
    }

    data.records.forEach((row, idx) => {
      const tr = document.createElement('tr');
      const isPhish = row.label === 1;
      const tagClass = isPhish ? 'tag-phish' : 'tag-safe';
      const labelText = isPhish ? 'Phishing' : 'Safe';
      const snippet = row.body.length > 70 ? row.body.substring(0, 70) + '...' : row.body;

      tr.innerHTML = `
        <td><span class="${tagClass}">${labelText}</span></td>
        <td>${escapeHtml(row.sender || 'Unknown')}</td>
        <td><strong>${escapeHtml(row.subject || 'No Subject')}</strong></td>
        <td>${escapeHtml(snippet)}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick='openModal(${JSON.stringify(row).replace(/'/g, "&apos;")})'>Inspect</button>
        </td>
      `;
      tbody.appendChild(tr);
    });

    document.getElementById('page-info').textContent = `Showing Page ${data.page} of ${data.total_pages} (${data.total_records} Total)`;
    document.getElementById('btn-prev').disabled = (data.page <= 1);
    document.getElementById('btn-next').disabled = (data.page >= data.total_pages);
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--color-magenta);">Error loading dataset: ${err.message}</td></tr>`;
  }
}

function changePage(delta) {
  currentDatasetPage += delta;
  if (currentDatasetPage < 1) currentDatasetPage = 1;
  fetchDataset();
}

function setDatasetFilter(filter) {
  datasetFilter = filter;
  currentDatasetPage = 1;
  document.querySelectorAll('.filter-btn').forEach(btn => btn.classList.remove('active'));
  event.target.classList.add('active');
  fetchDataset();
}

let searchTimeout;
function onSearchInput() {
  clearTimeout(searchTimeout);
  searchTimeout = setTimeout(() => {
    datasetSearchQuery = document.getElementById('dataset-search').value.trim();
    currentDatasetPage = 1;
    fetchDataset();
  }, 300);
}

// MODAL CONTROLS
function openModal(record) {
  activeModalRecord = record;
  document.getElementById('modal-title').textContent = `Dataset Record #${record.label === 1 ? 'Phish' : 'Safe'}`;
  document.getElementById('modal-label').textContent = record.label === 1 ? 'PHISHING' : 'SAFE';
  document.getElementById('modal-label').className = record.label === 1 ? 'badge tag-phish' : 'badge tag-safe';
  document.getElementById('modal-sender').textContent = record.sender || 'N/A';
  document.getElementById('modal-subject').textContent = record.subject || 'N/A';
  document.getElementById('modal-body-text').textContent = record.body;

  document.getElementById('email-modal').classList.remove('hidden');
}

function closeModal() {
  document.getElementById('email-modal').classList.add('hidden');
}

function useSampleInAnalyzer() {
  if (!activeModalRecord) return;
  closeModal();

  // Switch to Analyzer tab
  document.querySelector('.nav-btn[data-tab="tab-analyzer"]').click();

  document.getElementById('email-subject').value = activeModalRecord.subject || '';
  document.getElementById('email-sender').value = activeModalRecord.sender || '';
  document.getElementById('email-body').value = activeModalRecord.body || '';

  analyzeEmail();
}

function escapeHtml(str) {
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
