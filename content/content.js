/**
 * PatchGuard - Content Script (Monde isolé)
 * Pont sécurisé avec gestionnaire de notifications empilables (Toast Manager)
 */

(function () {
  'use strict';

  // 1. Injecter guard-main.js dans le monde MAIN de la page
  try {
    const script = document.createElement('script');
    script.src = chrome.runtime.getURL('content/guard-main.js');
    script.onload = function () {
      this.remove();
    };
    (document.head || document.documentElement).appendChild(script);
  } catch (err) {
    console.error('[PatchGuard] Erreur lors de l\'injection du module de protection:', err);
  }

  // 2. Synchroniser la configuration
  function syncConfiguration() {
    chrome.runtime.sendMessage({ action: 'GET_SECURITY_STATUS' }, (response) => {
      if (chrome.runtime.lastError || !response) return;

      const currentHost = window.location.hostname;
      const isWhitelisted = (response.whitelist || []).some(d => currentHost.includes(d));

      window.dispatchEvent(new CustomEvent('__patchguard_configure__', {
        detail: {
          autoBlock: isWhitelisted ? false : (response.effectiveAutoBlock ?? true),
          isBrowserVulnerable: response.isBrowserVulnerable ?? false,
          strictMode: response.strictMode ?? false,
          whitelist: response.whitelist || [],
          isWhitelisted: isWhitelisted
        }
      }));
    });
  }

  syncConfiguration();

  // 3. Gestionnaire de conteneur de notifications (Évite la superposition des alertes successives)
  function getOrCreateToastContainer() {
    let container = document.getElementById('patchguard-toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'patchguard-toast-container';
      container.style.cssText = `
        position: fixed;
        top: 16px;
        right: 16px;
        z-index: 2147483647;
        width: 420px;
        max-width: calc(100vw - 32px);
        display: flex;
        flex-direction: column;
        gap: 12px;
        pointer-events: none;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      `;
      (document.body || document.documentElement).appendChild(container);
    }
    return container;
  }

  // 4. Écouter les alertes de menace émises par guard-main.js
  window.addEventListener('__patchguard_threat_event__', (e) => {
    const threat = e.detail;
    if (!threat) return;

    // Relayer au service-worker
    chrome.runtime.sendMessage({
      action: 'THREAT_DETECTED',
      threat: threat
    });

    // Afficher dans la pile de toasts (sans superposition !)
    displayStackedToast(threat);
  });

  // 5. Affichage d'une notification empilée intelligente (Regroupement si répétée)
  function displayStackedToast(threat) {
    const container = getOrCreateToastContainer();
    const toastKey = `${threat.domain}_${threat.signature}`;

    // Vérifier si une notification pour le même site et la même signature est déjà affichée
    const existingToast = container.querySelector(`[data-toast-key="${toastKey}"]`);
    if (existingToast) {
      let count = Number(existingToast.dataset.count || 1) + 1;
      existingToast.dataset.count = count;

      // Mettre à jour le compteur visuel (ex: x14)
      const countBadge = existingToast.querySelector('.pg-count-badge');
      if (countBadge) {
        countBadge.textContent = `x${count}`;
        countBadge.style.display = 'inline-block';
      }

      // Petite animation de pulsation pour signaler la nouvelle tentative bloquée
      existingToast.style.transform = 'scale(1.03)';
      setTimeout(() => { existingToast.style.transform = 'scale(1)'; }, 150);

      // Réinitialiser le timer de disparition
      if (existingToast._timer) clearTimeout(existingToast._timer);
      existingToast._timer = setTimeout(() => {
        existingToast.style.opacity = '0';
        existingToast.style.transform = 'translateX(50px)';
        setTimeout(() => existingToast.remove(), 250);
      }, 7000);

      return;
    }

    // Si plus de 3 toasts différents sont affichés, retirer le plus ancien
    if (container.children.length >= 3) {
      container.firstElementChild.remove();
    }

    const toast = document.createElement('div');
    toast.className = 'pg-toast-item';
    toast.dataset.toastKey = toastKey;
    toast.dataset.count = 1;

    toast.style.cssText = `
      pointer-events: auto;
      background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
      color: #f8fafc;
      border: 2px solid ${threat.autoBlocked ? '#ef4444' : '#f59e0b'};
      border-radius: 12px;
      padding: 14px 16px;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.6), 0 0 15px rgba(239, 68, 68, 0.2);
      font-size: 13px;
      line-height: 1.45;
      transition: all 0.25s ease;
      animation: pgSlideIn 0.25s ease-out;
    `;

    toast.innerHTML = `
      <style>
        @keyframes pgSlideIn {
          from { transform: translateX(50px); opacity: 0; }
          to { transform: translateX(0); opacity: 1; }
        }
        .pg-badge {
          display: inline-block;
          padding: 2px 8px;
          border-radius: 9999px;
          font-weight: 700;
          font-size: 10px;
          text-transform: uppercase;
          background: ${threat.autoBlocked ? '#dc2626' : '#d97706'};
          color: white;
          margin-bottom: 6px;
        }
        .pg-count-badge {
          display: none;
          background: #f43f5e;
          color: white;
          font-weight: 800;
          font-size: 11px;
          padding: 2px 8px;
          border-radius: 9999px;
          margin-left: 6px;
          box-shadow: 0 0 8px rgba(244, 63, 94, 0.6);
        }
      </style>
      <div style="display: flex; align-items: flex-start; justify-content: space-between; gap: 8px;">
        <div>
          <span class="pg-badge">${threat.autoBlocked ? 'Attaque Bloquée' : 'Alerte Détectée'}</span>
          <span class="pg-count-badge">x1</span>
          <h4 style="margin: 0 0 4px 0; font-size: 14px; font-weight: 700; color: #fff;">
            🛡️ Tentative interceptée : <span style="color: #38bdf8;">${threat.possibleCVE}</span>
          </h4>
        </div>
        <button class="pg-close-btn" style="background: none; border: none; color: #94a3b8; font-size: 18px; cursor: pointer; padding: 0 4px; line-height: 1;">&times;</button>
      </div>
      <p style="margin: 4px 0 6px 0; color: #cbd5e1; font-size: 12px;">
        Le site <b>${escapeHtml(threat.domain)}</b> a déclenché : <code>${escapeHtml(threat.signature)}</code>
      </p>
      <div style="background: rgba(0,0,0,0.35); border-radius: 6px; padding: 7px 10px; font-size: 11px; margin-bottom: 8px; border-left: 3px solid #ef4444;">
        <b style="color: #fca5a5;">Qu'auraient-ils pu récupérer :</b>
        <div style="color: #e2e8f0; margin-top: 2px;">Cookies de session, jetons OAuth et accès mémoire V8.</div>
      </div>
      <div style="display: flex; justify-content: flex-end; gap: 8px;">
        <button class="pg-dashboard-btn" style="background: #2563eb; color: white; border: none; border-radius: 6px; padding: 5px 10px; font-size: 11px; font-weight: 600; cursor: pointer;">
          Ouvrir le Dashboard &raquo;
        </button>
      </div>
    `;

    container.appendChild(toast);

    toast.querySelector('.pg-close-btn').addEventListener('click', () => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateX(50px)';
      setTimeout(() => toast.remove(), 250);
    });

    toast.querySelector('.pg-dashboard-btn').addEventListener('click', () => {
      chrome.runtime.sendMessage({ action: 'OPEN_DASHBOARD' });
      toast.remove();
    });

    toast._timer = setTimeout(() => {
      if (toast && toast.parentNode) {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(50px)';
        setTimeout(() => toast.remove(), 250);
      }
    }, 7000);
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
})();
