// DOM Elements
const themeToggle = document.getElementById('theme-toggle');
const checkForm = document.getElementById('check-form');
const domainInput = document.getElementById('domain-input');
const submitBtn = document.getElementById('submit-btn');
const clearBtn = document.getElementById('clear-btn');
const clearHistoryBtn = document.getElementById('clear-history');
const historyList = document.getElementById('history-list');

// UI States
const welcomeState = document.getElementById('welcome-state');
const loadingState = document.getElementById('loading-state');
const errorState = document.getElementById('error-state');
const errorMessage = document.getElementById('error-message');
const resultsDashboard = document.getElementById('results-dashboard');

// Dashboard Info Fields
const resultDomain = document.getElementById('result-domain');
const statusBadgeContainer = document.getElementById('status-badge-container');
const trustWarning = document.getElementById('trust-warning');
const warningReason = document.getElementById('warning-reason');
const resultDays = document.getElementById('result-days');
const resultProgressBar = document.getElementById('result-progress-bar');
const resultValidFrom = document.getElementById('result-valid-from');
const resultValidTo = document.getElementById('result-valid-to');
const resultCn = document.getElementById('result-cn');
const resultSubjectRaw = document.getElementById('result-subject-raw');
const resultIssuer = document.getElementById('result-issuer');
const resultIssuerRaw = document.getElementById('result-issuer-raw');
const resultSigAlgorithm = document.getElementById('result-sig-algorithm');
const resultPubKey = document.getElementById('result-pub-key');
const resultTlsVersion = document.getElementById('result-tls-version');
const resultCipher = document.getElementById('result-cipher');
const copyDetailsBtn = document.getElementById('copy-details-btn');

// Keep track of current cert details for the "Copy Details" feature
let currentCertData = null;

// ==========================================
// 1. Theme Configuration (Dark / Light Mode)
// ==========================================
function initTheme() {
  const savedTheme = localStorage.getItem('securssl_theme') || 'dark';
  document.documentElement.setAttribute('data-theme', savedTheme);
}

themeToggle.addEventListener('click', () => {
  const currentTheme = document.documentElement.getAttribute('data-theme');
  const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', newTheme);
  localStorage.setItem('securssl_theme', newTheme);
});

// ==========================================
// 2. Search History Manager (Local Storage)
// ==========================================
function getSearchHistory() {
  try {
    const history = localStorage.getItem('securssl_history');
    const entries = history ? JSON.parse(history) : [];
    return Array.isArray(entries)
      ? entries.filter(item => typeof item?.domain === 'string' && typeof item.status === 'string')
      : [];
  } catch (e) {
    return [];
  }
}

function saveSearchHistory(domain, status) {
  let history = getSearchHistory();
  
  // Normalize domain
  const normalizedDomain = domain.toLowerCase().trim();
  
  // Filter out the domain if it already exists (we will move it to the top)
  history = history.filter(item => item.domain !== normalizedDomain);
  
  // Insert at the beginning of the list
  history.unshift({ domain: normalizedDomain, status: status.toLowerCase() });
  
  // Keep only the last 10 unique domains
  if (history.length > 10) {
    history = history.slice(0, 10);
  }
  
  localStorage.setItem('securssl_history', JSON.stringify(history));
  renderHistory();
}

function renderHistory() {
  const history = getSearchHistory();
  historyList.innerHTML = '';
  
  if (history.length === 0) {
    historyList.innerHTML = '<p class="empty-history">No search history yet.</p>';
    return;
  }
  
  history.forEach(item => {
    const itemBtn = document.createElement('button');
    itemBtn.type = 'button';
    itemBtn.className = 'history-item';
    
    // Set status classes for dots
    let statusClass = 'valid';
    if (item.status === 'expiring soon') statusClass = 'expiring';
    if (item.status === 'expired') statusClass = 'expired';
    
    const domainLabel = document.createElement('span');
    domainLabel.className = 'history-domain';
    domainLabel.textContent = item.domain;
    const statusDot = document.createElement('span');
    statusDot.className = `history-status-dot ${statusClass}`;
    statusDot.title = `Status: ${item.status}`;
    itemBtn.append(domainLabel, statusDot);
    
    itemBtn.addEventListener('click', () => {
      domainInput.value = item.domain;
      performSSLCheck(item.domain);
    });
    
    historyList.appendChild(itemBtn);
  });
}

clearHistoryBtn.addEventListener('click', () => {
  localStorage.removeItem('securssl_history');
  renderHistory();
});

// ==========================================
// 3. UI State Transitions
// ==========================================
function setUIState(state) {
  // Hide all panels initially
  welcomeState.classList.add('hidden');
  loadingState.classList.add('hidden');
  errorState.classList.add('hidden');
  resultsDashboard.classList.add('hidden');
  
  // Show the requested state
  if (state === 'welcome') {
    welcomeState.classList.remove('hidden');
  } else if (state === 'loading') {
    loadingState.classList.remove('hidden');
  } else if (state === 'error') {
    errorState.classList.remove('hidden');
  } else if (state === 'results') {
    resultsDashboard.classList.remove('hidden');
  }
}

// ==========================================
// 4. API Request and Data Rendering
// ==========================================
async function performSSLCheck(domain) {
  if (!domain) return;
  
  setUIState('loading');
  submitBtn.disabled = true;
  submitBtn.querySelector('.btn-text').textContent = 'Checking...';
  
  try {
    const response = await fetch(`/api/check-ssl?domain=${encodeURIComponent(domain)}`);
    const data = await response.json();
    
    if (response.ok && data.success) {
      currentCertData = data;
      renderDashboard(data);
      saveSearchHistory(data.domain, data.status);
      setUIState('results');
    } else {
      showError(data.error || 'Failed to inspect domain. Please verify that the host is correct.');
    }
  } catch (err) {
    showError('Network error. Unable to contact the certificate check server.');
  } finally {
    submitBtn.disabled = false;
    submitBtn.querySelector('.btn-text').textContent = 'Check Certificate';
  }
}

function showError(message) {
  errorMessage.textContent = message;
  setUIState('error');
}

function renderDashboard(data) {
  // Set domain name
  resultDomain.textContent = data.domain;
  
  // Create status badge
  statusBadgeContainer.innerHTML = '';
  const badge = document.createElement('div');
  
  let statusText = '🟢 Valid';
  let badgeClass = 'valid';
  let progressClass = 'valid';
  
  if (data.status === 'Expiring Soon') {
    statusText = '🟡 Expiring Soon';
    badgeClass = 'expiring';
    progressClass = 'expiring';
  } else if (data.status === 'Expired') {
    statusText = '🔴 Expired';
    badgeClass = 'expired';
    progressClass = 'expired';
  }
  
  badge.className = `status-badge ${badgeClass}`;
  badge.innerHTML = `<span class="badge-dot"></span>${statusText}`;
  statusBadgeContainer.appendChild(badge);
  
  // Manage unauthorized certificate warnings (untrusted CA, hostname mismatch, etc.)
  if (!data.authorized) {
    trustWarning.classList.remove('hidden');
    warningReason.textContent = `Security Alert: ${data.errorReason || 'The SSL certificate is self-signed or has signature verification issues.'}`;
  } else {
    trustWarning.classList.add('hidden');
  }
  
  // Render Days Remaining & Validity dates
  const days = data.daysRemaining;
  resultDays.textContent = days > 0 ? days : '0';
  
  // Calculate percentage for progress fill
  // SSL certificates generally last for 90 to 398 days. We will calculate the real lifespan percentage if dates exist.
  let percentage = 0;
  if (data.validFrom && data.validTo) {
    const validFrom = new Date(data.validFrom);
    const validTo = new Date(data.validTo);
    const now = new Date();
    
    const lifespan = validTo - validFrom;
    const remaining = validTo - now;
    
    if (lifespan > 0 && remaining > 0) {
      percentage = Math.round((remaining / lifespan) * 100);
    }
  } else {
    percentage = days > 0 ? Math.min(100, Math.round((days / 365) * 100)) : 0;
  }
  
  resultProgressBar.className = `progress-fill ${progressClass}`;
  resultProgressBar.style.width = `${percentage}%`;
  
  // Date format utility
  const formatDate = (dateStr) => {
    if (!dateStr) return 'N/A';
    const date = new Date(dateStr);
    return date.toLocaleDateString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      timeZoneName: 'short'
    });
  };
  
  resultValidFrom.textContent = formatDate(data.validFrom);
  resultValidTo.textContent = formatDate(data.validTo);
  
  // Subject & Issuer
  resultCn.textContent = data.commonName;
  resultSubjectRaw.textContent = data.subject;
  resultIssuer.textContent = data.issuer;
  resultIssuerRaw.textContent = data.issuerRaw;
  
  // Crypto specs
  resultSigAlgorithm.textContent = data.signatureAlgorithm;
  resultPubKey.textContent = data.publicKeyInfo;
  resultTlsVersion.textContent = data.tlsVersion;
  resultCipher.textContent = data.cipher;
}

// ==========================================
// 5. Actions / Event Listeners
// ==========================================

checkForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const domain = domainInput.value.trim();
  if (domain) {
    performSSLCheck(domain);
  }
});

clearBtn.addEventListener('click', () => {
  domainInput.value = '';
  currentCertData = null;
  setUIState('welcome');
});

// Copy details to clipboard
copyDetailsBtn.addEventListener('click', async () => {
  if (!currentCertData) return;
  
  try {
    // Format JSON details nicely for copying
    const textToCopy = JSON.stringify(currentCertData, null, 2);
    await navigator.clipboard.writeText(textToCopy);
    
    // Visual feedback
    const originalText = copyDetailsBtn.innerHTML;
    copyDetailsBtn.innerHTML = `
      <svg class="btn-icon-sm" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="20 6 9 17 4 12"></polyline>
      </svg>
      <span>Copied to Clipboard!</span>
    `;
    copyDetailsBtn.style.borderColor = 'var(--status-valid)';
    copyDetailsBtn.style.color = 'var(--status-valid)';
    
    setTimeout(() => {
      copyDetailsBtn.innerHTML = originalText;
      copyDetailsBtn.style.borderColor = '';
      copyDetailsBtn.style.color = '';
    }, 2000);
  } catch (err) {
    alert('Failed to copy details to clipboard.');
  }
});

// ==========================================
// 6. Application Boot
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  renderHistory();
});
