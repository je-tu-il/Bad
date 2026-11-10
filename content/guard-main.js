/**
 * PatchGuard - Guard Main World Interceptor
 * S'exécute dans le contexte de la page pour surveiller les vecteurs d'exploitation
 * mémoire (Heap Spraying, JIT Stress, WebAssembly abuse, NOP sleds / shellcodes).
 */

(function () {
  'use strict';

  // Configuration par défaut (mise à jour via postMessage depuis content.js)
  let config = {
    autoBlock: true,
    isBrowserVulnerable: false,
    strictMode: false
  };

  // Suivi des métriques en mémoire
  const stats = {
    allocatedBytesInWindow: 0,
    allocationCount: 0,
    lastAllocTime: Date.now(),
    wasmCompileCount: 0,
    lastWasmTime: Date.now()
  };

  // Fenêtre glissante pour détection de Heap Spraying
  // NOTE TECHNIQUE : Un Heap Spray réel vise à saturer l'espace d'adressage mémoire du moteur V8.
  // Il nécessite impérativement un volume mémoire substantiel (> 35-50 Mo).
  // Des centaines de petits buffers de quelques octets (total < 10 Mo) sont normaux dans les applications
  // légitimes comme WhatsApp Web (chiffrement Signal/Olm), Discord, Teams ou les lecteurs audio/vidéo.
  const HEAP_SPRAY_MIN_BYTES = 35 * 1024 * 1024; // 35 Mo minimum requis
  const HEAP_SPRAY_HIGH_BYTES = 70 * 1024 * 1024; // 70 Mo seuil critique
  const HEAP_SPRAY_COUNT_THRESHOLD = 500; // 500 buffers consécutifs
  const TIME_WINDOW_MS = 1500; // en moins de 1,5 seconde

  function reportThreat(signature, details, possibleCVE) {
    // Vérifier si le domaine est dans la liste blanche
    if (config.whitelist && Array.isArray(config.whitelist)) {
      if (config.whitelist.some(d => window.location.hostname.includes(d))) {
        console.log(`[PatchGuard] Domaine exempté (liste blanche) : ${window.location.hostname}`);
        return;
      }
    }

    const payload = {
      signature: signature,
      details: details,
      possibleCVE: possibleCVE || "CVE-2024-V8-GENERIC",
      url: window.location.href,
      domain: window.location.hostname,
      timestamp: Date.now(),
      autoBlocked: config.autoBlock
    };

    window.dispatchEvent(new CustomEvent('__patchguard_threat_event__', {
      detail: payload
    }));

    if (config.autoBlock) {
      console.warn(`[PatchGuard SHIELD] Tentative d'exploitation interceptée: ${signature}`, details);
      throw new Error(`[PatchGuard] EXPLOIT NEUTRALISÉ : Détection de pattern malveillant (${signature}). Action stoppée.`);
    }
  }

  // Écoute de configuration depuis content.js
  window.addEventListener('__patchguard_configure__', (e) => {
    if (e.detail) {
      config = Object.assign(config, e.detail);
    }
  });

  // 1. DÉTECTION DU HEAP SPRAYING (ArrayBuffer, Float64Array, etc.)
  const OrigArrayBuffer = window.ArrayBuffer;
  const OrigFloat64Array = window.Float64Array;
  const OrigBigUint64Array = window.BigUint64Array;

  function trackAllocation(bytes, type) {
    const now = Date.now();
    if (now - stats.lastAllocTime > TIME_WINDOW_MS) {
      stats.allocatedBytesInWindow = 0;
      stats.allocationCount = 0;
    }
    stats.lastAllocTime = now;
    stats.allocatedBytesInWindow += bytes;
    stats.allocationCount++;

    // Seuil durci si le navigateur est obsolète
    const minBytesThreshold = (config.isBrowserVulnerable || config.strictMode)
      ? (HEAP_SPRAY_MIN_BYTES / 2) // ~17.5 Mo
      : HEAP_SPRAY_MIN_BYTES; // 35 Mo

    const criticalBytesThreshold = (config.isBrowserVulnerable || config.strictMode)
      ? (HEAP_SPRAY_HIGH_BYTES / 2) // ~35 Mo
      : HEAP_SPRAY_HIGH_BYTES; // 70 Mo

    const countThreshold = (config.isBrowserVulnerable || config.strictMode)
      ? 350
      : HEAP_SPRAY_COUNT_THRESHOLD;

    // Condition d'un Heap Spray authentique :
    // 1) Dépassement volumétrique massif (> 70 MB)
    // OU 2) Nombre d'allocations élevé (> 500) AVEC un volume réel supérieur à 35 MB
    // (Évite impérativement les faux positifs sur 0.1 MB alloués par WhatsApp/WebAssembly)
    const isMassiveVolume = stats.allocatedBytesInWindow >= criticalBytesThreshold;
    const isBufferFloodingWithVolume = (stats.allocationCount >= countThreshold) && (stats.allocatedBytesInWindow >= minBytesThreshold);

    if (isMassiveVolume || isBufferFloodingWithVolume) {
      const details = `Allocation massive de mémoire typique d'un Heap Spraying (${(stats.allocatedBytesInWindow / (1024 * 1024)).toFixed(1)} MB / ${stats.allocationCount} buffers en ${now - stats.lastAllocTime}ms via ${type}).`;
      
      // Réinitialiser les compteurs
      stats.allocatedBytesInWindow = 0;
      stats.allocationCount = 0;

      reportThreat(
        'HEAP_SPRAY',
        details,
        config.isBrowserVulnerable ? 'CVE-2024-0519 / CVE-2024-7971' : 'CVE-GENERIC-HEAP-SPRAY'
      );

      if (config.autoBlock) {
        return false;
      }
    }
    return true;
  }

  if (OrigArrayBuffer) {
    window.ArrayBuffer = function (byteLength, ...rest) {
      const allowed = trackAllocation(Number(byteLength) || 0, 'ArrayBuffer');
      if (!allowed && config.autoBlock) {
        throw new RangeError('[PatchGuard] Allocation ArrayBuffer bloquée car suspecte d\'exploit V8.');
      }
      return new OrigArrayBuffer(byteLength, ...rest);
    };
    window.ArrayBuffer.prototype = OrigArrayBuffer.prototype;
    Object.setPrototypeOf(window.ArrayBuffer, OrigArrayBuffer);
  }

  if (OrigFloat64Array) {
    window.Float64Array = function (...args) {
      const len = typeof args[0] === 'number' ? args[0] * 8 : 8;
      const allowed = trackAllocation(len, 'Float64Array');
      if (!allowed && config.autoBlock) {
        throw new RangeError('[PatchGuard] Allocation Float64Array bloquée (protection Heap Spray).');
      }
      return new OrigFloat64Array(...args);
    };
    window.Float64Array.prototype = OrigFloat64Array.prototype;
    Object.setPrototypeOf(window.Float64Array, OrigFloat64Array);
  }

  // 2. DÉTECTION D'ABUS WEBASSEMBLY (Wasm compilation flood / sandbox bypass)
  if (window.WebAssembly) {
    const origCompile = window.WebAssembly.compile;
    const origInstantiate = window.WebAssembly.instantiate;

    function checkWasmFlooding() {
      const now = Date.now();
      if (now - stats.lastWasmTime > 2000) {
        stats.wasmCompileCount = 0;
      }
      stats.lastWasmTime = now;
      stats.wasmCompileCount++;

      if (stats.wasmCompileCount > 25) {
        reportThreat(
          'WASM_MASS_COMPILE',
          `Rafale anormale de compilation WebAssembly (${stats.wasmCompileCount} modules en 2s). Risque d'exploit de dépassement mémoire JIT.`,
          'CVE-2024-4947'
        );
      }
    }

    if (origCompile) {
      window.WebAssembly.compile = function (...args) {
        checkWasmFlooding();
        return origCompile.apply(this, args);
      };
    }
    if (origInstantiate) {
      window.WebAssembly.instantiate = function (...args) {
        checkWasmFlooding();
        return origInstantiate.apply(this, args);
      };
    }
  }

  // 3. DÉTECTION DE SHELLCODE & NOP SLEDS DANS eval() OU Function()
  const origEval = window.eval;
  const NOP_SLED_REGEX = /(\x90{32,}|\u9090{16,}|\\x90\\x90|%u9090%u9090)/i;
  const ROP_PATTERN_REGEX = /(0x41414141|0x90909090|0xdeadbeef|\\xcc\\xcc\\xcc\\xcc)/i;

  function inspectCodePayload(code) {
    if (typeof code === 'string') {
      if (NOP_SLED_REGEX.test(code)) {
        reportThreat(
          'SHELLCODE_PATTERN',
          'Séquence NOP Sled / Shellcode x86/x64 détectée dans l\'exécution dynamique de script.',
          'CVE-2023-3079'
        );
        return false;
      }
      if (ROP_PATTERN_REGEX.test(code)) {
        reportThreat(
          'SHELLCODE_PATTERN',
          'Pattern de chaîne ROP / pointeur corrompu détecté dans un buffer injecté.',
          'CVE-2024-7971'
        );
        return false;
      }
    }
    return true;
  }

  window.eval = function (code) {
    if (!inspectCodePayload(code) && config.autoBlock) {
      throw new Error('[PatchGuard] Exécution eval() bloquée pour présence de signature shellcode.');
    }
    return origEval.apply(this, arguments);
  };

  const OrigFunction = window.Function;
  window.Function = function (...args) {
    const body = args[args.length - 1];
    if (typeof body === 'string' && !inspectCodePayload(body) && config.autoBlock) {
      throw new Error('[PatchGuard] Constructeur Function() bloqué : signature malveillante identifiée.');
    }
    return OrigFunction.apply(this, args);
  };
  window.Function.prototype = OrigFunction.prototype;

  // Signal d'initialisation réussie
  console.log('[PatchGuard] Protection active dans le contexte de la page.');
})();
