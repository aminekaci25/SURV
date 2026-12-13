# Portail n8n + LibreChat (admin / user)

## Qui se connecte à quoi ?

| Qui | Se connecte à | Comment |
|---|---|---|
| **user** | Portail (login) → **n8n** | Chat envoyé au webhook n8n via le serveur (`/api/chat`). Le navigateur ne voit jamais l'URL ni le secret du webhook. |
| **user** | **LibreChat** | Bouton « Ouvrir LibreChat » (compte LibreChat propre à l'utilisateur). |
| **admin** | Portail → n8n + LibreChat | Onglet Administration : état de n8n / LibreChat, liste des workflows (clé API n8n), création / suppression d'utilisateurs, création optionnelle du compte dans LibreChat. |
| **Portail (serveur)** | n8n | `POST N8N_WEBHOOK_URL` avec l'en-tête `X-Webhook-Secret`, `GET /healthz`, `GET /api/v1/workflows` (en-tête `X-N8N-API-KEY`). |
| **Portail (serveur)** | LibreChat | `GET /health`, et `POST /api/auth/register` si l'admin coche « Créer aussi dans LibreChat ». |

Le portail et LibreChat ont des comptes **séparés** (pas de SSO dans cette version).

## Variables d'environnement

Voir `.env.example` (secrets générés ; à coller dans Coolify > Environment Variables, ne pas les committer).

| Variable | Obligatoire | Rôle |
|---|---|---|
| `JWT_SECRET` | oui | Signature des sessions (32+ caractères) |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | oui | Compte admin (resynchronisé à chaque démarrage) |
| `USER_USERNAME` / `USER_PASSWORD` | non | Compte utilisateur de départ |
| `N8N_BASE_URL` | oui | URL de n8n (état + workflows) |
| `N8N_WEBHOOK_URL` | oui | URL du webhook du chat |
| `N8N_WEBHOOK_SECRET` | recommandé | Envoyé en `X-Webhook-Secret`, à vérifier dans n8n |
| `N8N_API_KEY` | non | n8n > Settings > n8n API (liste des workflows) |
| `LIBRECHAT_URL` | oui | URL publique de LibreChat (bouton) |
| `LIBRECHAT_API_URL` | non | URL interne Docker de LibreChat |
| `COOKIE_SECURE` | non | `true` en HTTPS (défaut), `false` en test HTTP |
| `SESSION_HOURS`, `N8N_TIMEOUT_MS`, `DATA_DIR`, `PORT` | non | Réglages |

## Côté n8n
1. Nœud **Webhook** : méthode POST, chemin `portail-chat`, réponse « Using Respond to Webhook » ou « Last node ».
2. Authentification : Header Auth, nom `X-Webhook-Secret`, valeur = `N8N_WEBHOOK_SECRET`.
3. Entrée reçue : `{ message, sessionId, user: { username, role } }`.
4. Sortie attendue : `{ "output": "texte de la réponse" }` (aussi acceptés : `reply`, `text`, `message`).

## Côté LibreChat
- Création de comptes depuis le portail : `ALLOW_REGISTRATION=true` dans le `.env` de LibreChat (à désactiver ensuite si vous voulez fermer l'inscription publique). Cette fonction n'a pas pu être testée ici.

## Déploiement (Coolify)
1. Poser ces fichiers dans un dépôt Git, créer l'application en mode **Dockerfile**, port 3000.
2. Ajouter les variables d'environnement.
3. Ajouter un **stockage persistant** monté sur `/data` (sinon les utilisateurs créés dans l'interface sont perdus à chaque redéploiement).
4. Domaine en HTTPS.

## Sécurité
Mots de passe hachés (bcrypt), session en cookie httpOnly, limitation des tentatives de connexion (8 / 15 min / IP), en-tête anti-CSRF, utilisateur non-root dans Docker. Changez les mots de passe générés dans `.env.example`.

## Testé
Connexion admin/user, droits admin, création d'utilisateur, anti-CSRF, mauvais mot de passe : OK en local. Non testés : appels réels vers votre n8n et LibreChat.
