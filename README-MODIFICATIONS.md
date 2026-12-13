# Network & CCTV Monitor — Node.js / Docker edition (v3.0)

Version conteneurisée de l'application de surveillance réseau & CCTV, prête à être
**connectée à votre n8n et à votre LibreChat**, avec rôles **Admin / User** et
variables d'environnement. Aucune donnée n'est simulée : seules les valeurs réellement
récupérées des équipements sont affichées ; les fonctions non supportées sont
clairement marquées « not supported » avec la raison.

## 1. Fichiers livrés

| Fichier | Rôle |
|---|---|
| `.dockerignore` | Exclut node_modules / data / secrets du contexte de build |
| `Dockerfile` | Image Node 20 Alpine (ping, arp, tzdata, CA certs), volume `/app/data`, healthcheck |
| `README-MODIFICATIONS.md` | Ce guide : env vars, rôles, intégrations n8n & LibreChat |
| `index.html` | Dashboard (login, rôles, gestion, intégrations) |
| `package-lock.json` | Lockfile npm (application zéro dépendance) |
| `package.json` | Manifeste npm (`npm start`) |
| `server.mjs` | Serveur Node : API REST, moteur de monitoring, sondes DVR/NVR, auth |

## 2. Variables d'environnement (générées / nécessaires)

| Variable | Obligatoire | Défaut | Description |
|---|---|---|---|
| `ADMIN_USERNAME` | non | `admin` | Nom du compte administrateur créé au premier démarrage |
| `ADMIN_PASSWORD` | **oui (1er démarrage)** | — | Mot de passe initial du admin ; il est haché (scrypt) puis stocké dans `data/users.json` — la variable peut être retirée ensuite |
| `PORT` | non | `3000` | Port d'écoute du dashboard et de l'API |
| `HOST` | non | `0.0.0.0` | Interface d'écoute (dans Docker, laisser `0.0.0.0`) |
| `DATA_DIR` | non | `/app/data` | Dossier persistant (config, users, events, samples, secrets) |
| `SESSION_SECRET` | non | généré | Clé HMAC des cookies de session ; sinon générée et sauvegardée dans `data/secrets.json` |
| `INTEGRATION_API_KEY` | non | généré | Clé API pour n8n / LibreChat ; sinon générée (visible dans Settings → Integrations) |
| `N8N_WEBHOOK_URL` | non | vide | URL du webhook n8n qui reçoit les alertes (pré-remplit Settings) |
| `N8N_WEBHOOK_TOKEN` | non | vide | Token optionnel envoyé dans l'en-tête `X-Webhook-Token` vers n8n |
| `SESSION_TTL_HOURS` | non | `12` | Durée de vie d'une session |
| `PING_COUNT` | non | `2` | Paquets ICMP par cycle |
| `PING_TIMEOUT_MS` | non | `2000` | Timeout ICMP |
| `HTTP_TIMEOUT_S` | non | `8` | Timeout des requêtes ISAPI / CGI / ONVIF |
| `TZ` | non | `UTC` | Fuseau horaire des horodatages |

Les secrets générés automatiquement (`sessionSecret`, `apiKey`) sont créés au premier
démarrage et persistés dans `data/secrets.json` — conservez ce volume.

## 3. Démarrage

```bash
# Build
docker build -t netcctv-monitor .

# Run (le mot de passe admin n'est requis qu'au tout premier démarrage)
docker run -d --name netcctv \
  --cap-add NET_RAW \
  --network host \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD='ChangeMe123!' \
  -e N8N_WEBHOOK_URL='https://n8n.mondomaine.com/webhook/cctv-alerts' \
  -v netcctv-data:/app/data \
  netcctv-monitor
```

- `--cap-add NET_RAW` : nécessaire pour le ping ICMP avec l'utilisateur non-root.
- `--network host` (Linux) : pratique pour scanner le LAN réel ; sinon publiez `-p 3000:3000`
  (le scan de sous-réseau verra alors le réseau du conteneur, pas celui de l'hôte).
- Le dashboard est sur `http://localhost:3000` (ou le port publié).

Sans Docker : `node server.mjs` avec Node ≥ 18.17 (aucun `npm install` nécessaire).

## 4. Rôles Admin / User

| Fonction | admin | user |
|---|---|---|
| Voir dashboard, statuts, alertes, événements, export CSV | ✔ | ✔ |
| Détail d'un appareil (HDD, caméras, recording) | ✔ | ✔ |
| Ajouter / modifier / supprimer des appareils | ✔ | ✖ |
| Scan réseau, « Check now », purge de l'historique | ✔ | ✖ |
| Réglages (intervalles, seuils HDD 80/90 %, re-alerte) | ✔ | ✖ |
| Intégrations (clé API, webhook n8n, test d'alerte) | ✔ | ✖ |
| Gestion des utilisateurs (créer, changer le rôle, supprimer) | ✔ | ✖ |

- Le compte **admin** est créé au premier démarrage depuis `ADMIN_USERNAME` / `ADMIN_PASSWORD`.
- L'admin crée ensuite des comptes **user** (onglet *Users*) ; mot de passe haché en
  **scrypt** + sel aléatoire ; session = cookie HttpOnly signé HMAC-SHA256.
- Le dernier admin ne peut pas être supprimé ni rétrogradé.
- Chaque utilisateur peut changer son propre mot de passe (onglet *Users*).

## 5. Connexion à n8n

**A) Recevoir les alertes (sortant)** — le moteur pousse chaque alerte vers votre webhook :

1. Dans n8n : nœud **Webhook** (méthode POST) → récupérez l'URL de production.
2. Dashboard → Settings → *Notifications — n8n webhook* : collez l'URL, activez la case,
   choisissez la sévérité minimale, **Save**, puis **Send test alert**.
3. Payload JSON reçu par n8n :

```json
{
  "app": "network-cctv-monitor",
  "severity": "critical",
  "message": "Office NVR (192.168.1.10) is OFFLINE - no reply",
  "timestamp": "2026-12-13T09:00:00.000Z",
  "summary": { "total_devices": 12, "online": 11, "offline": 1, "critical_active": 1 }
}
```

4. Dans le workflow n8n : routez vers Email / Telegram / Slack / Discord — l'application
   n'embarque pas de client SMTP : **toutes les notifications secondaires passent par n8n**.

**B) Interroger le monitoring (entrant)** — nœud HTTP Request dans n8n :

```
GET  {URL}/api/external/status      → résumé + liste des appareils (statut, latence, HDD)
GET  {URL}/api/external/events?limit=20&severity=critical
Header: X-API-Key: <clé affichée dans Settings → Integrations>
```

## 6. Connexion à LibreChat

L'API externe est décrite par une **spécification OpenAPI** servie sur
`/api/external/openapi.json` — format exact attendu par les **Agent Actions** de LibreChat.

1. LibreChat → Agents → Actions → *Add* → « Import from URL » :
   `http://<hôte-monitoring>:3000/api/external/openapi.json`
2. Authentification de l'action : type **API Key**, header `X-API-Key`, valeur = clé API
   (Settings → Integrations).
3. L'assistant peut alors répondre à « quels appareils sont hors ligne ? », « état des HDD ? »,
   « dernières alertes critiques ? » via `getMonitoringStatus` et `getRecentEvents`.

Alternative : `librechat.yaml` → endpoint custom pointant vers `server.mjs` si vous
préférez un proxy OpenAI-compatible (non inclus).

## 7. Monitoring supporté

- **Réseau** : ping (latence, perte de paquets), ports TCP additionnels (DVR bloquant ICMP
  → « online (ICMP blocked, TCP ok) »), scan /24 + ARP (adresses MAC), SNMP *non inclus*
  dans l'édition Node (marqué non supporté — utiliser la version Python si besoin).
- **DVR/NVR** : Hikvision ISAPI (device info, HDD, canaux caméras, recording, température
  si exposée), Dahua CGI (device info, HDD, video loss), ONVIF (device info). Auth Digest
  HTTP intégrée. Tout endpoint non répondu → « not supported » + raison.
- **Alertes** : appareil hors ligne / revenu en ligne, DVR injoignable, erreur/disque dur
  défaillant, HDD ≥ 80 % (warning) / ≥ 90 % (critical), perte de connexion caméra,
  enregistrement stoppé de façon inattendue, perte de paquets ≥ 50 %.
- **Historique** : événements (JSON, 5000 max) + échantillons de latence (20 000 max),
  export CSV, uptime % 24 h par appareil. Rétention configurable.

## 8. Sécurité

- Mots de passe : **scrypt** + sel ; comparaison à temps constant.
- Sessions : cookie `HttpOnly`, `SameSite=Lax`, signé HMAC-SHA256 (`SESSION_SECRET`).
- Clé API externe : en-tête `X-API-Key` ; régénérable en supprimant `data/secrets.json`
  (redémarrage) ou via la variable `INTEGRATION_API_KEY`.
- Les mots de passe DVR/NVR sont stockés dans `data/passwords.json` côté serveur et
  **jamais** renvoyés au navigateur.
- CORS non activé : l'API externe est faite pour être appelée serveur-à-serveur (n8n,
  LibreChat backend), pas depuis un navigateur tiers.

## 9. Modifications par rapport à la version Python (v1)

| Changement | Détail |
|---|---|
| Format imposé | Les 7 fichiers demandés uniquement ; app Node ESM zéro dépendance (`server.mjs`) |
| Conteneurisation | `Dockerfile` + `.dockerignore`, healthcheck `/healthz`, volume `/app/data` |
| Authentification | Login obligatoire, rôles **admin**/**user**, gestion des comptes dans l'UI |
| Variables d'env | `ADMIN_PASSWORD`, `N8N_WEBHOOK_URL`, `INTEGRATION_API_KEY`, etc. (§2) |
| Notifications | Webhook **n8n** (email/Telegram délégués au workflow n8n) ; desktop non applicable en conteneur |
| LibreChat | API externe + spec OpenAPI `/api/external/openapi.json` pour les Agent Actions |
| Stockage | JSON persistant (`config/users/events/samples/secrets/passwords`) au lieu de SQLite |
| Conservé | Moteur de monitoring, sondes Hikvision/Dahua/ONVIF, détection online/offline, seuils HDD 80/90 %, découverte réseau + ARP, « no fake data » |

## 9. Nouveautés v3.0 (fonctionnalités professionnelles)

Toutes les fonctionnalités ci-dessous sont **entièrement fonctionnelles** et testées (27 tests e2e dédiés + suite héritée).

| Fonctionnalité | Détails |
|---|---|
| **Multilingue EN / FR / AR** | Sélecteur dans la barre supérieure et le profil ; préférence enregistrée par utilisateur (serveur) + localStorage ; l'arabe bascule toute l'interface en **RTL** (`dir="rtl"`, sidebar inversée) |
| **Thèmes Clair / Sombre / Système** | Palette claire complète via variables CSS ; « Système » suit `prefers-color-scheme` en temps réel ; sauvegardé par compte |
| **Tableau de bord enrichi** | Cartes de statistiques 3D, **actions rapides** (tout contrôler, ajouter, scanner, export, aide) |
| **Centre de notifications** | Cloche avec badge non-lus (warning/critical), panneau déroulant, « tout marquer lu » (per-user `notif_seen_ts`) |
| **Profils utilisateurs** | Nom affiché, langue, thème ; changement de mot de passe ; sauvegarde automatique via `PUT /api/me/prefs` |
| **Exports** | **CSV** (UTF-8 BOM), **Excel .xlsx réel** (générateur ZIP/XML intégré, zéro dépendance) et **PDF** (rapport imprimable `window.print`) — pour équipements, événements et journal d'activité |
| **Journal d'activité** | `data/activity.json` — logins, CRUD équipements/utilisateurs, réglages, sauvegardes, restauration… ; API `/api/activity` avec filtre action + recherche ; visible par admin (lecture) et tous (lecture autorisée, sans données sensibles) |
| **Sécurité renforcée** | Verrouillage de connexion 60 s après 5 échecs (HTTP 429), scrypt, sessions HMAC 12 h, rôles ; les actions admin sont journalisées |
| **Sauvegarde & restauration** | `GET /api/admin/backup` (JSON téléchargeable : réglages, équipements, utilisateurs, événements, échantillons, identifiants) ; `POST /api/admin/restore` remplace tout et applique immédiatement (`engine.applyConfig`) |
| **Centre d'aide** | 9 articles dépliants (démarrage, alertes, rôles, sauvegarde, intégrations, FAQ) traduits en 3 langues |
| **À propos** | Modal : nom, version 3.0.0, édition, composants, développeur, contact |
| **Icônes 3D** | Tuiles SVG dégradées avec biseau lumineux, ombre portée colorée et hover animé (`.ico3d`) |
