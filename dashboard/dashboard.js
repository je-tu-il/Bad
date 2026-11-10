/**
 * PatchGuard - Dashboard Controller (SOC) avec 4 Onglets & Regroupement
 */

document.addEventListener('DOMContentLoaded', async () => {
  // Navigation par Onglets
  const navTabBtns = document.querySelectorAll('.nav-tab-btn');
  const tabPanes = document.querySelectorAll('.tab-pane');
  const pageTitleText = document.getElementById('page-title-text');
  const pageSubtitleText = document.getElementById('page-subtitle-text');

  const titles = {
    'tab-overview': { title: "Vue d'ensemble de la Sécurité", subtitle: "Surveillance active des failles mémoire et protection des sessions" },
    'tab-attacks': { title: "Attaques & Sites Bloqués (Groupés)", subtitle: "Regroupement intelligent des tentatives répétées pour chaque site web" },
    'tab-cves': { title: "Failles Navigateur & Synchronisation GitHub", subtitle: "Inventaire des vulnérabilités CVE officielles et état des correctifs" },
    'tab-forensics': { title: "Matrice d'Impact & Risques Médico-Légale", subtitle: "Ce que chaque faille permet de dérober et comment PatchGuard vous protège" },
    'tab-whitelist': { title: "Gestion de la Liste Blanche & Exclusions", subtitle: "Sites de confiance exemptés des contrôles stricts de mémoire (style uBlock Origin)" }
  };

  function switchTab(tabId) {
    navTabBtns.forEach(btn => btn.classList.toggle('active', btn.dataset.tab === tabId));
    tabPanes.forEach(pane => pane.classList.toggle('active', pane.id === tabId));

    if (titles[tabId]) {
      pageTitleText.textContent = titles[tabId].title;
      pageSubtitleText.textContent = titles[tabId].subtitle;
    }
  }

  navTabBtns.forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  const switchToAttacksBtn = document.querySelector('.switch-to-attacks-btn');
  if (switchToAttacksBtn) {
    switchToAttacksBtn.addEventListener('click', () => switchTab('tab-attacks'));
  }

  // Éléments du DOM
  const sideBrowserName = document.getElementById('side-browser-name');
  const sideBrowserVer = document.getElementById('side-browser-ver');
  const sideBrowserStatusPill = document.getElementById('side-browser-status-pill');
  const sideBlockModePill = document.getElementById('side-block-mode-pill');

  const kpiBlockedCount = document.getElementById('kpi-blocked-count');
  const kpiSitesCount = document.getElementById('kpi-sites-count');
  const kpiCvesCount = document.getElementById('kpi-cves-count');
  const syncTimestampBadge = document.getElementById('sync-timestamp-badge');

  const browserAlertBanner = document.getElementById('browser-alert-banner');
  const browserAlertTitle = document.getElementById('browser-alert-title');
  const browserAlertDesc = document.getElementById('browser-alert-desc');
  const overviewRecentList = document.getElementById('overview-recent-list');

  const attackTableBody = document.getElementById('attack-table-body');
  const dashboardCveGrid = document.getElementById('dashboard-cve-grid');

  const filterSearch = document.getElementById('filter-search');
  const filterSeverity = document.getElementById('filter-severity');

  const btnSyncCve = document.getElementById('btn-sync-cve');
  const btnExportJson = document.getElementById('btn-export-json');
  const btnClearLogs = document.getElementById('btn-clear-logs');

  const whitelistContainer = document.getElementById('whitelist-tags-container');
  const inputNewWhitelist = document.getElementById('input-new-whitelist');
  const btnAddWhitelist = document.getElementById('btn-add-whitelist');

  const forensicModal = document.getElementById('forensic-modal');
  const btnCloseModal = document.getElementById('btn-close-modal');
  const modalContent = document.getElementById('modal-content');

  let allLogs = [];
  let currentStatus = null;

  // Charger les données initiales
  async function loadDashboardData() {
    chrome.runtime.sendMessage({ action: 'GET_SECURITY_STATUS' }, (status) => {
      if (chrome.runtime.lastError || !status) return;
      currentStatus = status;

      sideBrowserName.textContent = status.browserName || 'Navigateur Inconnu';
      sideBrowserVer.textContent = status.version || '0.0.0.0';

      // Mode de blocage
      if (status.blockMode === 'always') {
        sideBlockModePill.textContent = 'Toujours Bloquer';
        sideBlockModePill.className = 'badge-pill red';
      } else if (status.blockMode === 'monitoring') {
        sideBlockModePill.textContent = 'Surveillance Seule';
        sideBlockModePill.className = 'badge-pill blue';
      } else {
        sideBlockModePill.textContent = 'Intelligent (Si Obsolète)';
        sideBlockModePill.className = 'badge-pill green';
      }

      const unpatched = status.unpatchedCVEs || [];
      const patched = status.patchedCVEs || [];
      kpiCvesCount.textContent = (unpatched.length + patched.length).toString();

      // Alerte spécifique si Brave ou Chrome nécessite une mise à jour
      if (unpatched.length > 0) {
        sideBrowserStatusPill.textContent = `${unpatched.length} faille(s) non patchée(s)`;
        sideBrowserStatusPill.className = 'badge-pill red';

        browserAlertBanner.className = 'alert-box danger';
        browserAlertTitle.textContent = `🚨 ${status.browserName} nécessite une mise à jour immédiate !`;
        browserAlertDesc.textContent = `Votre version actuelle (${status.version}) comporte ${unpatched.length} faille(s) critique(s) du moteur V8. PatchGuard protège activement vos sessions en interceptant les tentatives d'exploit.`;
      } else {
        sideBrowserStatusPill.textContent = 'À jour (Sécurisé)';
        sideBrowserStatusPill.className = 'badge-pill green';

        browserAlertBanner.className = 'alert-box safe';
        browserAlertTitle.textContent = `✅ ${status.browserName} est parfaitement à jour`;
        browserAlertDesc.textContent = `Toutes les vulnérabilités de sécurité répertoriées sont corrigées par votre navigateur. Le moteur bloque nativement les attaques.`;
      }

      const lastSyncDate = status.lastSyncTime ? new Date(status.lastSyncTime).toLocaleString() : 'Automatique';
      syncTimestampBadge.textContent = `Dernière synchro GitHub : ${lastSyncDate}`;

      renderCveGrid(unpatched, patched);
      renderWhitelistTags(status.whitelist || []);
    });

    chrome.runtime.sendMessage({ action: 'GET_THREAT_LOGS' }, (response) => {
      if (chrome.runtime.lastError || !response) return;
      allLogs = response.logs || [];
      updateKPIs(allLogs);
      applyFiltersAndRender();
      renderOverviewRecent(allLogs);
    });
  }

  // Calcul des métriques KPI
  function updateKPIs(logs) {
    kpiBlockedCount.textContent = logs.length;
    const uniqueDomains = new Set(logs.map(l => l.domain).filter(Boolean));
    kpiSitesCount.textContent = uniqueDomains.size;
  }

  // REGROUPEMENT INTELLIGENT DES ATTAQUES IDENTIQUES (SUPERPOSITION)
  // Évite d'aligner 15 lignes identiques pour un site comme WhatsApp
  function groupAttacks(logs) {
    const groups = new Map();

    logs.forEach(log => {
      const key = `${log.domain}_${log.signature}_${log.possibleCVE}`;
      if (!groups.has(key)) {
        groups.set(key, {
          ...log,
          count: 1,
          firstTimestamp: log.timestamp,
          lastTimestamp: log.timestamp,
          events: [log]
        });
      } else {
        const item = groups.get(key);
        item.count++;
        item.events.push(log);
        if (log.timestamp < item.firstTimestamp) item.firstTimestamp = log.timestamp;
        if (log.timestamp > item.lastTimestamp) item.lastTimestamp = log.timestamp;
      }
    });

    return Array.from(groups.values());
  }

  // Rendu de la table des attaques groupées
  function renderAttackTable(logs) {
    attackTableBody.innerHTML = '';
    const grouped = groupAttacks(logs);

    if (grouped.length === 0) {
      attackTableBody.innerHTML = `
        <tr>
          <td colspan="7" style="text-align: center; padding: 40px; color: #94a3b8;">
            Aucune tentative d'exploitation ne correspond aux critères de recherche.
          </td>
        </tr>
      `;
      return;
    }

    grouped.forEach(item => {
      const tr = document.createElement('tr');
      const timeStart = new Date(item.firstTimestamp).toLocaleTimeString();
      const timeEnd = new Date(item.lastTimestamp).toLocaleTimeString();
      const timeDisplay = item.count > 1 ? `${timeStart} → ${timeEnd}` : timeEnd;

      const stolenPills = (item.whatCouldBeStolen || [
        "Cookies de session",
        "Tokens d'authentification",
        "Mémoire JavaScript"
      ]).map(i => `<span class="pill-loot">⚠️ ${escapeHtml(i)}</span>`).join('');

      tr.innerHTML = `
        <td>
          <div class="site-badge">
            <span style="font-size: 16px;">🌐</span>
            <div>
              <div style="font-weight: 700;">${escapeHtml(item.domain || 'Page Locale')}</div>
              <div style="font-size: 11px; color: #94a3b8; font-weight: normal;">${escapeHtml((item.url || '').slice(0, 32))}...</div>
            </div>
          </div>
        </td>
        <td>
          <span class="count-pill">x${item.count}</span>
          <div class="time-range">${item.count > 1 ? 'tentatives groupées' : '1 tentative'}</div>
        </td>
        <td>
          <div class="attempt-desc">
            <b style="color: #38bdf8;">${escapeHtml(item.signature)}</b>
            <div style="margin-top: 2px;">${escapeHtml(item.whatTheyAttempted || item.details)}</div>
          </div>
        </td>
        <td>
          <div class="impact-pills">
            ${stolenPills}
          </div>
        </td>
        <td>
          <span style="font-family: monospace; font-weight: bold; color: #f43f5e;">
            ${escapeHtml(item.possibleCVE)}
          </span>
          <div style="font-size: 10px; color: #94a3b8;">${escapeHtml(item.riskLevel || 'CRITIQUE')}</div>
        </td>
        <td>
          <div>${timeDisplay}</div>
          <div class="status-blocked">🛡️ Neutralisé</div>
        </td>
        <td>
          <button class="btn btn-secondary btn-inspect" style="padding: 4px 10px; font-size: 11px;">
            🔍 Inspecter
          </button>
        </td>
      `;

      tr.querySelector('.btn-inspect').addEventListener('click', () => {
        openForensicModal(item);
      });

      attackTableBody.appendChild(tr);
    });
  }

  // Aperçu rapide des dernières activités sur l'onglet Vue d'ensemble
  function renderOverviewRecent(logs) {
    overviewRecentList.innerHTML = '';
    const grouped = groupAttacks(logs).slice(0, 5);

    if (grouped.length === 0) {
      overviewRecentList.innerHTML = '<div style="color: #94a3b8; padding: 12px 0;">✅ Aucune tentative d\'exploitation interceptée pour le moment.</div>';
      return;
    }

    grouped.forEach(item => {
      const el = document.createElement('div');
      el.style.cssText = 'background: rgba(15, 23, 42, 0.6); border: 1px solid #22314e; padding: 10px 14px; border-radius: 8px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center;';
      el.innerHTML = `
        <div>
          <div style="display: flex; align-items: center; gap: 8px;">
            <b style="color: #fff;">${escapeHtml(item.domain)}</b>
            <span class="count-pill" style="font-size: 10px; padding: 1px 6px;">x${item.count}</span>
            <span style="color: #38bdf8; font-size: 12px;">${escapeHtml(item.signature)}</span>
          </div>
          <div style="font-size: 12px; color: #94a3b8; margin-top: 2px;">Cible : <b style="color: #f43f5e;">${escapeHtml(item.possibleCVE)}</b> — Données protégées : Cookies & Sessions.</div>
        </div>
        <div style="color: #34d399; font-weight: 700; font-size: 12px;">🛡️ Bloqué</div>
      `;
      overviewRecentList.appendChild(el);
    });
  }

  // Rendu de la grille des CVEs
  function renderCveGrid(unpatched, patched) {
    dashboardCveGrid.innerHTML = '';
    const list = [
      ...unpatched.map(c => ({ ...c, isUnpatched: true })),
      ...patched.map(c => ({ ...c, isUnpatched: false }))
    ];

    list.forEach(cve => {
      const card = document.createElement('div');
      card.className = `cve-card ${cve.isUnpatched ? 'unpatched' : 'patched'}`;
      card.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <a href="${cve.github_advisory || '#'}" target="_blank" style="font-weight: bold; color: #38bdf8; text-decoration: none;">
            ${escapeHtml(cve.id)} ↗
          </a>
          <span class="badge-pill ${cve.isUnpatched ? 'red' : 'green'}">
            ${cve.isUnpatched ? 'NON PATCHÉ SUR CE NAVIGATEUR' : 'CORRIGÉ'}
          </span>
        </div>
        <div style="font-size: 12px; color: #cbd5e1;"><b>Cible :</b> ${escapeHtml(cve.target_component)} (${escapeHtml(cve.type)})</div>
        <p style="font-size: 12px; color: #94a3b8; margin: 4px 0;">${escapeHtml(cve.description)}</p>
        <div style="margin-top: auto; font-size: 11px; color: #38bdf8;"><b>Mitigation active :</b> ${escapeHtml(cve.mitigation || 'Surveillance stricte des tampons')}</div>
      `;
      dashboardCveGrid.appendChild(card);
    });
  }

  // Rendu de la Liste Blanche
  function renderWhitelistTags(list) {
    whitelistContainer.innerHTML = '';
    if (list.length === 0) {
      whitelistContainer.innerHTML = '<span style="color: #94a3b8;">Aucun site sur liste blanche.</span>';
      return;
    }

    list.forEach(domain => {
      const tag = document.createElement('div');
      tag.className = 'whitelist-tag';
      tag.innerHTML = `
        <span>🌐 ${escapeHtml(domain)}</span>
        <button class="btn-remove-tag" data-domain="${escapeHtml(domain)}" title="Retirer de la liste blanche">&times;</button>
      `;

      tag.querySelector('.btn-remove-tag').addEventListener('click', () => {
        chrome.runtime.sendMessage({
          action: 'TOGGLE_WHITELIST_DOMAIN',
          domain: domain
        }, () => loadDashboardData());
      });

      whitelistContainer.appendChild(tag);
    });
  }

  // Ajouter un domaine à la liste blanche
  btnAddWhitelist.addEventListener('click', () => {
    const val = inputNewWhitelist.value.trim().toLowerCase();
    if (!val) return;
    chrome.runtime.sendMessage({
      action: 'TOGGLE_WHITELIST_DOMAIN',
      domain: val
    }, () => {
      inputNewWhitelist.value = '';
      loadDashboardData();
    });
  });

  // Filtrage
  function applyFiltersAndRender() {
    const query = (filterSearch.value || '').toLowerCase();
    const severity = filterSeverity.value;

    const filtered = allLogs.filter(log => {
      const matchText = (
        (log.domain || '') +
        (log.signature || '') +
        (log.possibleCVE || '') +
        (log.details || '')
      ).toLowerCase().includes(query);

      const matchSeverity = severity === 'ALL' || (log.riskLevel === severity);
      return matchText && matchSeverity;
    });

    renderAttackTable(filtered);
  }

  filterSearch.addEventListener('input', applyFiltersAndRender);
  filterSeverity.addEventListener('change', applyFiltersAndRender);

  // Modal d'analyse médico-légale
  function openForensicModal(item) {
    modalContent.innerHTML = `
      <div class="forensic-block">
        <div class="forensic-title">Site Web & Regroupement</div>
        <div><b>Domaine :</b> <span style="color: #38bdf8; font-weight: bold;">${escapeHtml(item.domain)}</span></div>
        <div><b>Nombre de tentatives bloquées :</b> <span class="count-pill">x${item.count}</span></div>
        <div><b>Période observée :</b> ${new Date(item.firstTimestamp).toLocaleTimeString()} → ${new Date(item.lastTimestamp).toLocaleTimeString()}</div>
        <div style="margin-top: 4px; font-size: 11px; color: #94a3b8; word-break: break-all;"><b>URL :</b> ${escapeHtml(item.url)}</div>
      </div>

      <div class="forensic-block">
        <div class="forensic-title">Qu'ont-ils essayé de faire ? (« De faire quoi »)</div>
        <p style="color: #f1f5f9; margin-bottom: 6px;">${escapeHtml(item.whatTheyAttempted)}</p>
        <div style="font-size: 11px; color: #94a3b8;"><b>Signature technique :</b> <code>${escapeHtml(item.signature)}</code></div>
        <div style="font-size: 11px; color: #94a3b8; margin-top: 2px;"><b>Détails de la trace :</b> ${escapeHtml(item.details)}</div>
      </div>

      <div class="forensic-block" style="border-left: 3px solid #ef4444;">
        <div class="forensic-title" style="color: #ef4444;">Qu'auraient-ils pu récupérer ? (« Impact en cas de succès »)</div>
        <ul style="padding-left: 20px; color: #cbd5e1; font-size: 13px;">
          ${(item.whatCouldBeStolen || []).map(i => `<li style="margin-bottom: 4px;"><b>${escapeHtml(i)}</b></li>`).join('')}
        </ul>
        <div style="margin-top: 8px; font-size: 12px; color: #fca5a5;">
          <b>Scénario du pire :</b> ${escapeHtml(item.worstCaseScenario || 'Prise de contrôle arbitraire.')}
        </div>
      </div>

      <div class="forensic-block" style="border-left: 3px solid #10b981;">
        <div class="forensic-title" style="color: #10b981;">Interception PatchGuard</div>
        <div style="color: #e2e8f0; font-size: 13px;">
          Les ${item.count} tentative(s) ont été interceptées et avortées avec succès avant d'atteindre la mémoire du navigateur.
        </div>
      </div>
    `;

    forensicModal.classList.remove('hidden');
  }

  btnCloseModal.addEventListener('click', () => forensicModal.classList.add('hidden'));
  forensicModal.addEventListener('click', (e) => {
    if (e.target === forensicModal) forensicModal.classList.add('hidden');
  });

  // Bouton Synchro GitHub CVEs
  btnSyncCve.addEventListener('click', () => {
    btnSyncCve.textContent = '🔄 Synchronisation GitHub en cours...';
    btnSyncCve.disabled = true;

    chrome.runtime.sendMessage({ action: 'SYNC_CVE_ONLINE' }, () => {
      setTimeout(() => {
        btnSyncCve.textContent = '✅ Base GitHub à jour';
        setTimeout(() => {
          btnSyncCve.textContent = '🔄 Synchroniser GitHub CVEs';
          btnSyncCve.disabled = false;
        }, 2000);
        loadDashboardData();
      }, 800);
    });
  });

  // Exporter le rapport en JSON
  btnExportJson.addEventListener('click', () => {
    const reportData = {
      generatedAt: new Date().toISOString(),
      browser: currentStatus,
      incidents: allLogs
    };

    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `patchguard-security-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // Vider les logs
  btnClearLogs.addEventListener('click', () => {
    if (confirm("Voulez-vous réinitialiser l'historique des attaques interceptées ?")) {
      chrome.runtime.sendMessage({ action: 'CLEAR_THREAT_LOGS' }, () => {
        loadDashboardData();
      });
    }
  });

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // Initialisation
  loadDashboardData();
  setInterval(loadDashboardData, 5000);
});
