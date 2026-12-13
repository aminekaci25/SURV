# ITIMS Admin — IT Infrastructure Monitoring System (Phase 1: Admin Application)

Application d'administration centralisée pour surveiller les **PC Windows** et les
**DVR / NVR** de plusieurs sociétés, depuis une seule interface.

> **Périmètre strict (lecture seule)** : l'intégration DVR/NVR récupère uniquement des
> **métadonnées** (modèle, n° de série, caméras, HDD, firmware, alarmes déclarées).
> **Aucun flux vidéo, aucune lecture d'enregistrement, aucun contrôle PTZ** n'est implémenté.
> **Aucune connexion P2P cloud n'est simulée ou tentée** — l'enregistrement P2P stocke
> l'identification ; les données réelles proviennent d'une sonde réseau documentée
> (Hikvision ISAPI / Dahua CGI) ou, à l'étape 2, de l'agent Windows déployé sur place.

## 1. Démarrage

```bash
ADMIN_PASSWORD='StrongPass123' PORT=3300 node server.mjs
# ou
docker build -t itims-admin . && docker run -p 3300:3300 -e ADMIN_PASSWORD='StrongPass123' -v itims-data:/app/data itims-admin
```

Premier lancement : l'utilisateur `admin` est créé depuis `ADMIN_PASSWORD` (haché scrypt,
la variable peut ensuite être retirée). **Zéro dépendance npm** — seuls `node:http`,
`node:crypto`, `node:net`, `node:child_process` sont utilisés.

## 2. Modules livrés

| Module | Contenu |
|---|---|
| **Gestion multi-sociétés** | Création / édition / archivage / suppression, profil complet (raison sociale, logo/couleur, RC, taxe, adresse, contact, téléphone, email, notes techniques, contrat, sites/branches) |
| **Tableau de bord global** | Total sociétés, appareils, PC, DVR/NVR, en ligne / hors ligne, alertes critiques, alertes HDD, alertes antivirus/sécurité, statistiques société par société, notifications récentes |
| **Tableau de bord société** | Profil + statistiques de la société + ses appareils groupés par site/département (isolation stricte) |
| **PC (Windows)** | Ajout manuel ou **enregistrement par QR** ; **QR d'enrollment unique généré pour chaque PC** (SVG imprimable, clé révocable) ; interface prête pour les données du futur agent |
| **DVR / NVR** | Ajout manuel ou **scan du QR P2P** (décodage local via BarcodeDetector du navigateur, saisie manuelle en secours) ; sonde réseau réelle en lecture seule |
| **Détail appareil** | Informations complètes, état, données de supervision, historique (sparkline + table), notifications, dernière synchronisation |
| **Centre de notifications** | Critique / avertissement / info, déconnexions, HDD, antivirus, firewall, mises à jour Windows, seuils configurables (Paramètres) |
| **Journal d'activité** | Toutes les actions d'administration (admin uniquement) |
| **Exports** | CSV, Excel (.xlsx réel, générateur ZIP intégré) et PDF (rapport imprimable) pour PC, DVR, notifications, activité |
| **Données démo** | Bouton « Load demo dataset » : 2 sociétés `DEMO —…` clairement étiquetées ; chaque objet démo porte un badge **DEMO** visible partout |

## 3. API Windows Agent (étape 2 — l'agent .EXE n'est PAS développé ici)

| Endpoint | Auth | Rôle |
|---|---|---|
| `POST /api/agent/enroll` | token du QR (`ITIMS1\|device\|key`) | Enregistre l'agent (hostname, OS, IP, MAC) |
| `POST /api/agent/heartbeat` | `Authorization: Bearer <key>` (clé unique par PC) | Reçoit : santé HDD + SMART, espaces disques, taille des fichiers temporaires, antivirus (nom/état/âge des définitions), CPU/RAM, températures CPU/GPU, mises à jour Windows, firewall, services, uptime |
| `GET /api/agent/config` | Bearer | Renvoie l'intervalle de heartbeat + seuils |

Sécurité : clé d'agent 192 bits révocable depuis l'interface, scrypt pour les mots de passe,
sessions HMAC-Signed cookies 12 h, verrouillage 60 s après 5 échecs de login.
Déployer derrière un reverse proxy **HTTPS** pour le chiffrement du transport.

Test sans attendre l'agent : `node scripts/mock_agent.cjs <enroll_token>` (harnais de test,
hors livrable) ou bouton **Demo dataset** dans l'interface.

## 4. Intégration DVR/NVR (réelle uniquement)

| Marque | API utilisée | Données récupérées |
|---|---|---|
| Hikvision | ISAPI (HTTP Digest) `/ISAPI/System/deviceInfo`, `/ISAPI/ContentMgmt/Storage/hdd`, `/ISAPI/ContentMgmt/InputProxy/channels(/status)` | Nom, modèle, n° série, firmware, hardware, HDD (état/capacité/libre), canaux caméra (nom + statut) |
| Dahua | HTTP CGI `magicBox.cgi`, `storage.cgi`, `devStat.cgi` | Idem (perte vidéo par canal) |
| Générique / ONVIF | Auto-détection Hikvision puis Dahua | Erreurs honnêtes si non joignable |

Les valeurs non exposées par l'API du constructeur (p. ex. modèle/n° de série des caméras
distants, journal d'alarmes complet) sont affichées comme telles — **jamais inventées**.
Un appareil P2P sans IP reste `pending` : rien n'est simulé.

## 5. Fichiers livrés

| Fichier | Rôle |
|---|---|
| `server.mjs` | Serveur Node : API REST, multi-tenant, QR, sondes, agent API, moteur d'alertes |
| `qrlib.cjs` | qrcode-generator 1.4.4 (MIT, © Kazuhiko Arase) — génération des QR d'enrollment |
| `index.html` | Interface admin complète (SPA, zéro dépendance CDN) |
| `package.json` | `npm start` (zéro dépendance) |
| `Dockerfile` | Image Node 20 Alpine, volume `/app/data`, healthcheck |
| `data/` | Persistance JSON (companies, devices, events, history, users, activity, settings) |

## 6. Prêt pour l'étape 2

L'architecture impose déjà : identifiant unique par appareil, clé d'agent révocable,
journalisation, historique de supervision, seuils d'alerte, rôles (admin / lecture seule)
et séparation stricte par société. L'agent Windows n'a plus qu'à appeler les trois
endpoints documentés ci-dessus.
