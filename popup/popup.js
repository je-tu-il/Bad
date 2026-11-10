/**
 * PatchGuard - Popup Controller
 */

document.addEventListener('DOMContentLoaded', async () => {
  // Éléments du DOM
  const browserNameEl = document.getElementById('browser-name');
  const browserVersionEl = document.getElementById('browser-version');
  const shieldStatusBadge = document.getElementById('shield-status-badge');
  const shieldStatusText = document.getElementById('shield-status-text');
  const unpatchedCountText = document.getElementById('unpatched-count-text');
  const unpatchedDetailText = document.getElementById('unpatched-detail-text');
  const cveSummaryBox = document.getElementById('cve-summary-box');

  const currentSiteDomainEl = document.getElementById('current-site-domain');
  const btnToggleSitePower = document.getElementById('btn-toggle-site-power');
  const siteStatusHintEl = document.getElementById('site-status-hint');

  const selectBlockMode = document.getElementById('select-block-mode');
  const blockModeExplanation = document.getElementById('block-mode-explanation');
  const toggleNotifications = document.getElementById('toggle-notifications');

  const tabBtns = document.querySelectorAll('.tab-btn');
  const tabContents = document.querySelectorAll('.tab-content');
  const threatsCountEl = document.getElementById('threats-count');
  const cvesCountEl = document.getElementById('cves-count');
  const threatListEl = document.getElementById('threat-list');
  const cveListEl = document.getElementById('cve-list');

  const recheckBtn = document.getElementById('recheck-btn');
  const clearLogsBtn = document.getElementById('clear-logs-btn');
  const testSandboxBtn = document.getElementById('test-sandbox-btn');
  const openDashboardBtn = document.getElementById('open-dashboard-btn');

  let currentDomain = '';
  let currentWhitelist = [];

  // 1. Détection de l'onglet actif et du domaine actuel
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs[0] && tabs[0].url) {
      const url = new URL(tabs[0].url);
      currentDomain = url.hostname || 'page locale';
      currentSiteDomainEl.textContent = currentDomain;
    } else {
      currentSiteDomainEl.textContent = 'Non applicable';
    }
  } catch (e) {
    currentSiteDomainEl.textContent = 'Page système';
  }

  // 2. Gestion du bouton d'exclusion style uBlock Origin
  btnToggleSitePower.addEventListener('click', () => {
    if (!currentDomain || currentDomain.includes('chrome://') || currentDomain === 'Non applicable') return;

    chrome.runtime.sendMessage({
      action: 'TOGGLE_WHITELIST_DOMAIN',
      domain: currentDomain
    }, (res) => {
      if (res && res.success) {
        currentWhitelist = res.whitelist || [];
        updateSitePowerUI(res.isWhitelisted);
      }
    });
  });

  function updateSitePowerUI(isWhitelisted) {
    if (isWhitelisted) {
      btnToggleSitePower.className = 'power-btn disabled-site';
      siteStatusHintEl.className = 'site-hint whitelisted';
      siteStatusHintEl.innerHTML = `⚠️ Protection <b>désactivée</b> pour ce site (Liste blanche)`;
    } else {
      btnToggleSitePower.className = 'power-btn active';
      siteStatusHintEl.className = 'site-hint safe';
      siteStatusHintEl.innerHTML = `🛡️ Protection <b>active</b> sur ce site`;
    }
  }

  // Ouvrir le grand dashboard
  if (openDashboardBtn) {
    openDashboardBtn.addEventListener('click', () => {
      chrome.runtime.sendMessage({ action: 'OPEN_DASHBOARD' });
    });
  }

  // Gestion des onglets
  tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      tabBtns.forEach(b => b.classList.remove('active'));
      tabContents.forEach(c => c.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(btn.dataset.tab);
      if (target) target.classList.add('active');
    });
  });

  // Charger le statut de sécurité complet
  async function loadStatus() {
    chrome.runtime.sendMessage({ action: 'GET_SECURITY_STATUS' }, (status) => {
      if (chrome.runtime.lastError || !status) return;

      browserNameEl.textContent = status.browserName || 'Navigateur Inconnu';
      browserVersionEl.textContent = `Version : ${status.version || '0.0.0'}`;

      currentWhitelist = status.whitelist || [];
      const isWhitelisted = currentWhitelist.some(d => currentDomain.includes(d));
      updateSitePowerUI(isWhitelisted);

      // Mode de blocage
      selectBlockMode.value = status.blockMode || 'vulnerable_only';
      updateBlockModeExplanation(selectBlockMode.value);
      toggleNotifications.checked = status.notificationsEnabled ?? true;

      const unpatched = status.unpatchedCVEs || [];
      const patched = status.patchedCVEs || [];
      cvesCountEl.textContent = unpatched.length;

      if (unpatched.length > 0) {
        cveSummaryBox.className = 'cve-summary danger';
        cveSummaryBox.querySelector('.summary-icon').textContent = '🚨';
        unpatchedCountText.textContent = `${unpatched.length} faille(s) non patchée(s) sur ce ${status.browserName}`;
        unpatchedDetailText.textContent = 'Mise à jour du navigateur vivement recommandée pour corriger les failles V8.';

        shieldStatusBadge.className = 'badge badge-red';
        shieldStatusText.textContent = 'Mise à jour requise';
      } else {
        cveSummaryBox.className = 'cve-summary safe';
        cveSummaryBox.querySelector('.summary-icon').textContent = '✅';
        unpatchedCountText.textContent = 'Navigateur à jour';
        unpatchedDetailText.textContent = 'Toutes les failles connues de la base sont corrigées.';

        shieldStatusBadge.className = 'badge badge-green';
        shieldStatusText.textContent = 'Protégé';
      }

      renderCVEList(unpatched, patched);
    });

    loadThreatLogs();
  }

  function updateBlockModeExplanation(mode) {
    if (mode === 'vulnerable_only') {
      blockModeExplanation.textContent = "💡 Règle intelligente : si le navigateur est à jour, la faille est déjà corrigée dans le moteur ; aucun script n'est inutilement bloqué.";
    } else if (mode === 'always') {
      blockModeExplanation.textContent = "⚠️ Blocage strict : tout comportement suspect sera stoppé même si le navigateur est à jour (défense en profondeur).";
    } else {
      blockModeExplanation.textContent = "👁️ Surveillance passive : alerte dans les logs et dashboard, mais ne bloque aucune exécution.";
    }
  }

  selectBlockMode.addEventListener('change', () => {
    const val = selectBlockMode.value;
    updateBlockModeExplanation(val);
    chrome.runtime.sendMessage({
      action: 'UPDATE_SETTINGS',
      settings: { blockMode: val }
    });
  });

  toggleNotifications.addEventListener('change', () => {
    chrome.runtime.sendMessage({
      action: 'UPDATE_SETTINGS',
      settings: { notificationsEnabled: toggleNotifications.checked }
    });
  });

  function renderCVEList(unpatched, patched) {
    cveListEl.innerHTML = '';
    const all = [
      ...unpatched.map(c => ({ ...c, isUnpatched: true })),
      ...patched.map(c => ({ ...c, isUnpatched: false }))
    ];

    if (all.length === 0) {
      cveListEl.innerHTML = '<div class="empty-state">Aucune faille répertoriée pour ce navigateur.</div>';
      return;
    }

    all.forEach(cve => {
      const item = document.createElement('div');
      item.className = `cve-item ${cve.isUnpatched ? 'unpatched' : 'patched'}`;
      item.innerHTML = `
        <div class="cve-header">
          <a href="${cve.github_advisory || '#'}" target="_blank" class="cve-title">${cve.id}</a>
          <span class="cve-status-pill ${cve.isUnpatched ? 'danger' : 'success'}">
            ${cve.isUnpatched ? 'NON PATCHÉ' : 'CORRIGÉ'}
          </span>
        </div>
        <div style="font-size: 10px; color: #94a3b8;">
          Composant : <b>${cve.target_component}</b> | Type : <i>${cve.type}</i>
        </div>
        <div class="cve-desc">${cve.description}</div>
      `;
      cveListEl.appendChild(item);
    });
  }

  function loadThreatLogs() {
    chrome.runtime.sendMessage({ action: 'GET_THREAT_LOGS' }, (response) => {
      if (chrome.runtime.lastError || !response) return;

      const logs = response.logs || [];
      threatsCountEl.textContent = logs.length;
      threatListEl.innerHTML = '';

      if (logs.length === 0) {
        threatListEl.innerHTML = `
          <div class="empty-state">
            <span>✅ Aucune tentative d'exploit détectée récemment.</span>
          </div>
        `;
        return;
      }

      logs.slice(0, 10).forEach(threat => {
        const item = document.createElement('div');
        item.className = 'threat-item';
        const dateStr = new Date(threat.timestamp).toLocaleTimeString();

        item.innerHTML = `
          <div class="threat-header">
            <span class="threat-domain">${escapeHtml(threat.domain)}</span>
            <span class="threat-time">${dateStr}</span>
          </div>
          <div class="threat-desc">${escapeHtml(threat.details)}</div>
          <div style="display: flex; gap: 6px; align-items: center; margin-top: 4px;">
            <span class="threat-tag">${escapeHtml(threat.signature)}</span>
            <span style="font-size: 10px; color: #94a3b8;">Cible : <b>${escapeHtml(threat.possibleCVE)}</b></span>
          </div>
        `;
        threatListEl.appendChild(item);
      });
    });
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  recheckBtn.addEventListener('click', () => {
    recheckBtn.style.transform = 'rotate(360deg)';
    chrome.runtime.sendMessage({ action: 'RE_AUDIT_BROWSER' }, () => {
      setTimeout(() => {
        recheckBtn.style.transform = 'none';
        loadStatus();
      }, 400);
    });
  });

  clearLogsBtn.addEventListener('click', () => {
    chrome.runtime.sendMessage({ action: 'CLEAR_THREAT_LOGS' }, () => {
      loadThreatLogs();
    });
  });

  testSandboxBtn.addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('test-page/test-exploit.html') });
  });

  loadStatus();
});
