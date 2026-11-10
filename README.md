# 🛡️ PatchGuard - Détecteur d'Exploits & CVE Navigateur

**PatchGuard** est une extension de sécurité (WebExtension Manifest V3) conçue pour :
1. **Identifier automatiquement votre navigateur et sa version exacte** (Chrome, Edge, Brave, Firefox, etc.).
2. **Auditer les vulnérabilités de sécurité connues (CVEs)** et vérifier si votre version est à jour ou si elle comporte des failles non corrigées issues des avis de sécurité (GitHub Advisories & Chromium Security).
3. **Détecter les tentatives d'exploitation en direct** (Heap Spraying, NOP Sled / Shellcodes, abus de compilation WebAssembly, pollution de prototype).
4. **Protéger même si votre navigateur n'est pas à jour** : durcissement dynamique des seuils d'allocation mémoire et interception des techniques zero-day / n-day.
5. **Mode Autobloquant** : neutralise instantanément le script malveillant avant qu'il ne corrompe la mémoire du moteur (V8 / SpiderMonkey).
6. **Alertes & Notifications** : notification native Windows/OS + bannière visuelle in-page + journal des incidents dans le panneau de l'extension.

---

## 🚀 Installation rapide (Moins de 30 secondes)

### Sur Google Chrome, Brave ou Microsoft Edge :
1. Ouvrez votre navigateur et rendez-vous sur :
   - Sur Chrome : `chrome://extensions`
   - Sur Edge : `edge://extensions`
   - Sur Brave : `brave://extensions`
2. Activez le **Mode développeur** (en haut à droite).
3. Cliquez sur **"Charger l'extension non empaquetée"** (ou *Load unpacked*).
4. Sélectionnez le dossier du projet :
   ```
   e:\Reste\PROJET_PERSO\Bad
   ```
5. L'icône de bouclier **PatchGuard** apparaît dans votre barre d'extensions !

---

## 🧪 Tester immédiatement l'extension (Laboratoire de simulation)

Une page de simulation est fournie dans l'extension :
1. Cliquez sur l'icône **PatchGuard** dans votre navigateur.
2. Cliquez sur le bouton en bas : **"🧪 Tester la détection d'exploit (Simulation)"**.
3. Ou ouvrez directement le fichier [test-exploit.html](file:///e:/Reste/PROJET_PERSO/Bad/test-page/test-exploit.html) dans votre navigateur.
4. Cliquez sur l'un des boutons de simulation :
   - **Heap Spraying (Inondation mémoire V8)** : tentative d'allocation de 80 MB en rafale.
   - **Payload Shellcode & NOP Sled** : tentative d'injection dynamique `eval()` avec signatures de débordement mémoire.
   - **Abus WebAssembly** : rafale de compilation de modules pour stresser le compilateur JIT.
5. Observez :
   - L'interception immédiate par le **Mode Autobloquant**.
   - La **notification native Windows**.
   - La bannière d'alerte sur la page.
   - L'ajout de l'incident dans le journal de l'extension avec l'identification de la CVE ciblée.

---

## ⚙️ Architecture & Fonctionnement

- **`manifest.json`** : Configuration Manifest V3 conforme aux exigences de sécurité modernes.
- **`background/service-worker.js`** : Service worker d'arrière-plan analysant le navigateur, comparant la version aux CVEs, envoyant les notifications système et comptabilisant les attaques.
- **`content/guard-main.js`** : Module injecté dans le contexte d'exécution de la page (`MAIN world`) pour intercepter les allocations mémoires critiques (`ArrayBuffer`, `Float64Array`, `WebAssembly.compile`, `eval()`).
- **`content/content.js`** : Pont sécurisé entre la page et l'extension affichant les bannières d'alerte.
- **`data/vulnerabilities.json`** : Base de données des CVEs majeures avec versions corrigées, indicateurs d'exploitation et liens GitHub Advisories.
- **`popup/`** : Interface utilisateur claire avec commutateurs en direct (*Mode Autobloquant*, *Protection Renforcée*, *Notifications*), liste des failles et historique des attaques.
