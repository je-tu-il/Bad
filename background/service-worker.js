/**
 * PatchGuard - Service Worker d'Arrière-Plan (Manifest V3)
 * Gère l'audit du navigateur, la synchronisation automatique des CVEs (GitHub / OSV),
 * les notifications système, l'analyse d'impact médico-légale et le dashboard.
 */

const STORAGE_KEYS = {
  SETTINGS: 'pg_settings',
  THREAT_LOGS: 'pg_threat_logs',
  BROWSER_STATUS: 'pg_browser_status',
  CVE_DATABASE: 'pg_cve_database',
  LAST_SYNC: 'pg_last_sync'
};

const DEFAULT_SETTINGS = {
  autoBlock: true,
  blockMode: 'vulnerable_only', // 'vulnerable_only' (par défaut: bloque si non maj), 'always' (toujours bloquer), 'monitoring' (alerte seule)
  strictMode: true,
  notificationsEnabled: true,
  autoUpdateHours: 12,
  whitelist: ['web.whatsapp.com', 'teams.microsoft.com', 'discord.com']
};

// Suivi pour l'anti-spam / debounce des notifications système
const notificationThrottle = new Map();

// Analyse d'impact détaillée : qu'essayaient-ils de faire et qu'auraient-ils pu voler ?
function computeForensicImpact(signature, possibleCVE) {
  switch (signature) {
    case 'HEAP_SPRAY':
      return {
        whatTheyAttempted: "Inondation et corruption de la mémoire du tas (Heap) JavaScript V8 pour écraser les pointeurs mémoire et neutraliser l'ASLR.",
        whatCouldBeStolen: [
          "Cookies de session de vos autres onglets (banques, messageries, réseaux)",
          "Jetons d'authentification (tokens JWT, sessions OAuth)",
          "Contenu des pages web privées ouvertes en mémoire",
          "Données saisies dans les formulaires de navigation"
        ],
        worstCaseScenario: "Dépassement de mémoire permettant l'évasion du bac à sable (Sandbox Escape) et l'exécution de code sur votre ordinateur sans confirmation.",
        riskLevel: "CRITIQUE"
      };

    case 'SHELLCODE_PATTERN':
      return {
        whatTheyAttempted: "Injection de code binaire natif direct (Shellcode / ROP chain) via des instructions d'écrasement de pile d'exécution.",
        whatCouldBeStolen: [
          "Mots de passe stockés dans le trousseau du navigateur",
          "Clés de sessions et identifiants persistants",
          "Fichiers locaux de votre disque dur accessibles par les permissions du navigateur",
          "Historique complet et favoris confidentiels"
        ],
        worstCaseScenario: "Prise de contrôle à distance (RCE - Remote Code Execution) et installation furtive d'un logiciel espion ou d'un infostealer.",
        riskLevel: "CRITIQUE"
      };

    case 'WASM_MASS_COMPILE':
      return {
        whatTheyAttempted: "Déclenchement d'un bug dans le compilateur Just-In-Time (JIT) WebAssembly pour forcer une écriture hors limites.",
        whatCouldBeStolen: [
          "Données sensibles mises en cache dans le navigateur",
          "Clés cryptographiques et portefeuilles web (Web3/Crypto wallets)",
          "Identifiants de comptes connectés"
        ],
        worstCaseScenario: "Plantage volontaire du processus de rendu (Crash) pour détourner le flux d'exécution et déborder du bac à sable.",
        riskLevel: "ÉLEVÉ"
      };

    case 'PROTOTYPE_POLLUTION_ATTACK':
      return {
        whatTheyAttempted: "Altération des prototypes natifs JavaScript (Object/Array) pour injecter des propriétés arbitraires et falsifier la logique interne.",
        whatCouldBeStolen: [
          "Détournement d'actions utilisateur (Cross-Site Scripting universel / UXSS)",
          "Lecture non autorisée de données privées sur la page",
          "Bypass des défenses CSP (Content Security Policy)"
        ],
        worstCaseScenario: "Vol d'informations d'identification saisies sur des formulaires.",
        riskLevel: "MOYEN"
      };

    default:
      return {
        whatTheyAttempted: `Tentative d'exploitation de vulnérabilité mémoire ciblant ${possibleCVE}.`,
        whatCouldBeStolen: [
          "Sessions de navigation actives",
          "Cookies de connexion sécurisés",
          "Données personnelles de l'utilisateur"
        ],
        worstCaseScenario: "Compromission de la sécurité de la session de navigation.",
        riskLevel: "ÉLEVÉ"
      };
  }
}

// Détection du navigateur et de la version
function detectBrowser() {
  const ua = navigator.userAgent;
  let browserName = 'Chromium';
  let version = '0.0.0.0';

  if (ua.includes('Edg/')) {
    browserName = 'Microsoft Edge';
    const match = ua.match(/Edg\/([\d.]+)/);
    if (match) version = match[1];
  } else if (ua.includes('Brave/')) {
    browserName = 'Brave';
    const match = ua.match(/Chrome\/([\d.]+)/);
    if (match) version = match[1];
  } else if (ua.includes('Chrome/')) {
    browserName = 'Google Chrome';
    const match = ua.match(/Chrome\/([\d.]+)/);
    if (match) version = match[1];
  } else if (ua.includes('Firefox/')) {
    browserName = 'Mozilla Firefox';
    const match = ua.match(/Firefox\/([\d.]+)/);
    if (match) version = match[1];
  } else if (ua.includes('Safari/') && !ua.includes('Chrome/')) {
    browserName = 'Apple Safari';
    const match = ua.match(/Version\/([\d.]+)/);
    if (match) version = match[1];
  }

  return { browserName, version };
}

// Comparateur sémantique de versions
function compareVersions(v1, v2) {
  const parts1 = (v1 || '0').split('.').map(Number);
  const parts2 = (v2 || '0').split('.').map(Number);
  const maxLen = Math.max(parts1.length, parts2.length);

  for (let i = 0; i < maxLen; i++) {
    const num1 = parts1[i] || 0;
    const num2 = parts2[i] || 0;
    if (num1 > num2) return 1;
    if (num1 < num2) return -1;
  }
  return 0;
}

// Obtenir la base CVE (du cache ou du fichier local)
async function getVulnerabilityDatabase() {
  const cached = await chrome.storage.local.get(STORAGE_KEYS.CVE_DATABASE);
  if (cached[STORAGE_KEYS.CVE_DATABASE] && cached[STORAGE_KEYS.CVE_DATABASE].cves) {
    return cached[STORAGE_KEYS.CVE_DATABASE];
  }

  // Chargement initial depuis vulnerabilities.json
  const response = await fetch(chrome.runtime.getURL('data/vulnerabilities.json'));
  const data = await response.json();
  await chrome.storage.local.set({ [STORAGE_KEYS.CVE_DATABASE]: data });
  return data;
}

// Synchronisation en ligne automatique depuis GitHub Security Advisories
async function syncCVEsOnline() {
  console.log('[PatchGuard] Synchronisation en ligne des failles de sécurité...');
  const currentDb = await getVulnerabilityDatabase();

  try {
    // Interrogation de l'API publique GitHub Security Advisories
    const response = await fetch('https://api.github.com/advisories?per_page=20&sort=published&direction=desc', {
      headers: { 'Accept': 'application/vnd.github+json' }
    });

    if (response.ok) {
      const advisories = await response.json();
      let newCount = 0;

      for (const adv of advisories) {
        if (!adv.cve_id) continue;
        const exists = currentDb.cves.some(c => c.id === adv.cve_id);
        const isBrowserRelated = (adv.summary && (adv.summary.includes('Chrome') || adv.summary.includes('Chromium') || adv.summary.includes('Firefox') || adv.summary.includes('V8')));

        if (!exists && isBrowserRelated) {
          currentDb.cves.unshift({
            id: adv.cve_id,
            browser: adv.summary.includes('Firefox') ? 'Firefox' : 'Chromium',
            target_component: 'Moteur Navigateur (GitHub Advisory)',
            type: adv.classification || 'Sécurité Navigateur',
            severity: adv.severity ? adv.severity.toUpperCase() : 'HIGH',
            fixed_version: '999.0.0', // Marqué à surveiller
            in_the_wild: true,
            description: adv.summary || adv.description,
            exploit_indicators: ["HEAP_SPRAY", "JIT_OPTIMIZE_LOOP"],
            github_advisory: adv.html_url || `https://github.com/advisories/${adv.ghsa_id}`,
            mitigation: "Surveillance renforcée des allocations dynamiques."
          });
          newCount++;
        }
      }

      currentDb.last_updated = new Date().toISOString().split('T')[0];
      await chrome.storage.local.set({
        [STORAGE_KEYS.CVE_DATABASE]: currentDb,
        [STORAGE_KEYS.LAST_SYNC]: Date.now()
      });

      console.log(`[PatchGuard] Synchronisation terminée : ${newCount} nouvelle(s) faille(s) intégrée(s).`);
    }
  } catch (err) {
    console.warn('[PatchGuard] Synchro en ligne indisponible, utilisation du cache local sécurisé:', err);
  }

  return await auditBrowserSecurity();
}

// Audit complet du navigateur
async function auditBrowserSecurity() {
  const { browserName, version } = detectBrowser();
  const cveData = await getVulnerabilityDatabase();

  const unpatchedCVEs = [];
  const patchedCVEs = [];

  for (const cve of (cveData.cves || [])) {
    const isTargetBrowser = 
      cve.browser === 'All (Chromium & Firefox)' ||
      (cve.browser === 'Chromium' && (browserName.includes('Chrome') || browserName.includes('Edge') || browserName.includes('Brave') || browserName.includes('Chromium'))) ||
      (cve.browser === 'Firefox' && browserName.includes('Firefox'));

    if (isTargetBrowser) {
      if (compareVersions(version, cve.fixed_version) < 0) {
        unpatchedCVEs.push(cve);
      } else {
        patchedCVEs.push(cve);
      }
    }
  }

  const syncInfo = await chrome.storage.local.get(STORAGE_KEYS.LAST_SYNC);

  const status = {
    browserName,
    version,
    isBrowserVulnerable: unpatchedCVEs.length > 0,
    unpatchedCount: unpatchedCVEs.length,
    unpatchedCVEs,
    patchedCVEs,
    totalKnownCVEs: (cveData.cves || []).length,
    lastAuditTime: Date.now(),
    lastSyncTime: syncInfo[STORAGE_KEYS.LAST_SYNC] || Date.now()
  };

  await chrome.storage.local.set({ [STORAGE_KEYS.BROWSER_STATUS]: status });
  updateBadge(status);
  return status;
}

// Mise à jour du badge
async function updateBadge(status) {
  const logs = await getThreatLogs();
  const recentThreats = logs.filter(l => Date.now() - l.timestamp < 3600000);

  if (recentThreats.length > 0) {
    chrome.action.setBadgeText({ text: '!' });
    chrome.action.setBadgeBackgroundColor({ color: '#DC2626' });
  } else if (status && status.isBrowserVulnerable) {
    chrome.action.setBadgeText({ text: `${status.unpatchedCount}` });
    chrome.action.setBadgeBackgroundColor({ color: '#F59E0B' });
  } else {
    chrome.action.setBadgeText({ text: 'OK' });
    chrome.action.setBadgeBackgroundColor({ color: '#10B981' });
  }
}

async function getSettings() {
  const result = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
  return Object.assign({}, DEFAULT_SETTINGS, result[STORAGE_KEYS.SETTINGS] || {});
}

async function getThreatLogs() {
  const result = await chrome.storage.local.get(STORAGE_KEYS.THREAT_LOGS);
  return result[STORAGE_KEYS.THREAT_LOGS] || [];
}

// Enregistrement d'une attaque avec analyse médico-légale de l'impact
async function handleThreatDetected(threat) {
  const settings = await getSettings();

  // 1. Vérification de la liste blanche de confiance
  if (settings.whitelist && Array.isArray(settings.whitelist)) {
    if (settings.whitelist.some(d => (threat.domain || '').includes(d))) {
      console.log(`[PatchGuard] Événement ignoré car sur liste blanche : ${threat.domain}`);
      return;
    }
  }

  const currentLogs = await getThreatLogs();
  const forensic = computeForensicImpact(threat.signature, threat.possibleCVE);

  const enrichedThreat = {
    id: `threat_${Date.now()}_${Math.random().toString(36).substr(2, 6)}`,
    ...threat,
    autoBlocked: settings.autoBlock,
    whatTheyAttempted: forensic.whatTheyAttempted,
    whatCouldBeStolen: forensic.whatCouldBeStolen,
    worstCaseScenario: forensic.worstCaseScenario,
    riskLevel: forensic.riskLevel
  };

  currentLogs.unshift(enrichedThreat);
  if (currentLogs.length > 200) currentLogs.pop();
  await chrome.storage.local.set({ [STORAGE_KEYS.THREAT_LOGS]: currentLogs });

  // 2. Anti-Spam / Regroupement des notifications système natives (Brave / Windows)
  if (settings.notificationsEnabled) {
    const domainKey = threat.domain || 'unknown';
    const now = Date.now();
    const existing = notificationThrottle.get(domainKey) || { count: 0, lastNotifTime: 0 };

    existing.count++;

    // Si une notification a été envoyée il y a moins de 8 secondes, on met à jour la même
    // notification existante au lieu d'en créer une nouvelle qui recouvrirait l'écran
    const notificationId = `pg_threat_${domainKey.replace(/[^a-zA-Z0-9]/g, '_')}`;

    if (now - existing.lastNotifTime < 8000) {
      try {
        chrome.notifications.update(notificationId, {
          title: `🛡️ PatchGuard : [x${existing.count}] Attaques neutralisées !`,
          message: `Site : ${threat.domain}\n${existing.count} tentatives bloquées consécutivement.\nDonnées protégées : Sessions & Cookies.`
        });
      } catch (e) {
        // Ignorer si la mise à jour échoue
      }
    } else {
      existing.lastNotifTime = now;
      try {
        chrome.notifications.create(notificationId, {
          type: 'basic',
          iconUrl: chrome.runtime.getURL('icons/icon128.png'),
          title: settings.autoBlock ? '🚨 PatchGuard : Attaque Neutralisée !' : '⚠️ PatchGuard : Menace Détectée !',
          message: `Site : ${threat.domain}\nTentative : ${forensic.whatTheyAttempted.slice(0, 80)}...\nDonnées protégées : Cookies & Sessions.`,
          priority: 2
        });
      } catch (e) {
        console.warn('[PatchGuard] Notification non envoyée:', e);
      }
    }

    notificationThrottle.set(domainKey, existing);
  }

  const statusRes = await chrome.storage.local.get(STORAGE_KEYS.BROWSER_STATUS);
  updateBadge(statusRes[STORAGE_KEYS.BROWSER_STATUS]);
}

// Gestion des alarmes périodiques (Auto-update sans que l'utilisateur n'ait besoin de demander)
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'auto-update-cve-alarm') {
    console.log('[PatchGuard] Alarme périodique : mise à jour des vulnérabilités...');
    syncCVEsOnline();
  }
});

// Installation & Initialisation
chrome.runtime.onInstalled.addListener(async () => {
  console.log('[PatchGuard] Initialisation...');
  await getSettings();
  await auditBrowserSecurity();

  // Définir la tâche récurrente toutes les 12 heures (720 minutes)
  chrome.alarms.create('auto-update-cve-alarm', {
    periodInMinutes: 720
  });

  // Effectuer un premier scan en ligne dès l'installation
  setTimeout(() => syncCVEsOnline(), 3000);
});

chrome.runtime.onStartup.addListener(async () => {
  await auditBrowserSecurity();
  syncCVEsOnline();
});

// Messages
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    switch (message.action) {
      case 'GET_SECURITY_STATUS': {
        const settings = await getSettings();
        const statusRes = await chrome.storage.local.get(STORAGE_KEYS.BROWSER_STATUS);
        const status = statusRes[STORAGE_KEYS.BROWSER_STATUS] || await auditBrowserSecurity();

        // Calcul du blocage effectif selon la règle intelligente demandée par l'utilisateur :
        // Si 'vulnerable_only' : on ne bloque que si le navigateur n'est pas à jour !
        let effectiveAutoBlock = false;
        if (settings.blockMode === 'always') {
          effectiveAutoBlock = true;
        } else if (settings.blockMode === 'vulnerable_only') {
          effectiveAutoBlock = Boolean(status.isBrowserVulnerable);
        } else if (settings.blockMode === 'monitoring') {
          effectiveAutoBlock = false;
        }

        sendResponse({
          ...settings,
          ...status,
          effectiveAutoBlock
        });
        break;
      }

      case 'TOGGLE_WHITELIST_DOMAIN': {
        const settings = await getSettings();
        const domain = (message.domain || '').toLowerCase().trim();
        let list = settings.whitelist || [];

        if (list.includes(domain)) {
          list = list.filter(d => d !== domain);
        } else {
          list.push(domain);
        }

        settings.whitelist = list;
        await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: settings });
        sendResponse({ success: true, whitelist: list, isWhitelisted: list.includes(domain) });
        break;
      }

      case 'THREAT_DETECTED': {
        await handleThreatDetected(message.threat);
        sendResponse({ success: true });
        break;
      }

      case 'GET_THREAT_LOGS': {
        const logs = await getThreatLogs();
        sendResponse({ logs });
        break;
      }

      case 'CLEAR_THREAT_LOGS': {
        await chrome.storage.local.set({ [STORAGE_KEYS.THREAT_LOGS]: [] });
        const statusRes = await chrome.storage.local.get(STORAGE_KEYS.BROWSER_STATUS);
        updateBadge(statusRes[STORAGE_KEYS.BROWSER_STATUS]);
        sendResponse({ success: true });
        break;
      }

      case 'UPDATE_SETTINGS': {
        const current = await getSettings();
        const updated = Object.assign({}, current, message.settings);
        await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: updated });
        sendResponse({ success: true, settings: updated });
        break;
      }

      case 'RE_AUDIT_BROWSER': {
        const status = await auditBrowserSecurity();
        sendResponse({ success: true, status });
        break;
      }

      case 'SYNC_CVE_ONLINE': {
        const status = await syncCVEsOnline();
        sendResponse({ success: true, status });
        break;
      }

      case 'OPEN_DASHBOARD': {
        chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/dashboard.html') });
        sendResponse({ success: true });
        break;
      }

      default:
        sendResponse({ error: 'Action inconnue' });
    }
  })();
  return true;
});
