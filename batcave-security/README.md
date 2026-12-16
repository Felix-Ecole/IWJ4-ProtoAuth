# TP1 - Système de Sécurité de la Batcave

Serveur centralisé d'authentification et de contrôle d'accès au Bat-Ordinateur, missionné par Bruce Wayne et Alfred Pennyworth.

Le système s'appuie sur une authentification HTTP **Basic Auth**, un hachage salé via **Bcrypt** et une persistance sous **SQLite** (`better-sqlite3`).

### Sommaire
- [1. Contexte et Architecture Fonctionnelle](#1-contexte-et-architecture-fonctionnelle)
- [2. Modèle de Données SQLite (`database.db`)](#2-modèle-de-données-sqlite-databasedb)
- [3. Spécification des Endpoints de l'API](#3-spécification-des-endpoints-de-lapi)
- [4. TP2 - Le Système de Badges de la Batcave (Modernisation)](#4-tp2---le-système-de-badges-de-la-batcave-modernisation)
- [5. TP3 - Le Système de Jetons de la Batcave (Architecture Stateless)](#5-tp3---le-système-de-jetons-de-la-batcave-architecture-stateless)
- [6. TP4 - Opération Arkham Citadel (Mode Zéro-Confiance & 2FA TOTP)](#6-tp4---opération-arkham-citadel-mode-zéro-confiance--2fa-totp)
- [7. TP5 - Le Multivers de la Batcave (OAuth 2.0 & OIDC)](#7-tp5---le-multivers-de-la-batcave-oauth-20--oidc)

---

## 1. Contexte et Architecture Fonctionnelle

Le module assure le cloisonnement entre les espaces d'accès public et les ressources confidentielles de la Batcave :

- **Registre des justiciers** : Formulaire d'enregistrement (`/register.html`) avec validation stricte côté serveur (mot de passe $\ge 8$ caractères, suppression des espaces résiduels, gestion des conflits d'unicité avec code `409 Conflict` et hachage `bcrypt`). Les comptes créés sont persistés localement dans le fichier SQLite `database.db` (table `users`), consultable avec l'extension VS Code *SQLite Viewer*.
- **Protection Basic Auth** : Interception systématique des routes sensibles par le middleware `basicAuth`. En cas d'identifiants absents ou invalides, retour d'un statut `401 Unauthorized` avec l'en-tête standard `WWW-Authenticate: Basic realm="Batcave"`.
- **Espace opérationnel & Rapports** : Console du Bat-Ordinateur servie depuis un répertoire privé (`/bat-computer`), restitution nominative du profil (`GET /api/me`), exposition de l'arsenal tactique (`GET /api/secrets`) et persistance des notes de mission (`/api/reports`).
- **Mesures de sécurité avancées** : Contrôle d'accès basé sur les rôles (RBAC) interdisant les endpoints sensibles aux agents non autorisés (`403 : Accès refusé`), journalisation systématique dans la table `logs`, protection anti force brute (blocage temporaire de 30 secondes après 3 échecs) et point de déconnexion `/logout`.

---

## 2. Modèle de Données SQLite (`database.db`)

```sql
-- Table des utilisateurs et rôles
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'JUSTICIER'
);

-- Table des rapports de mission
CREATE TABLE reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Table des journaux d'audit de sécurité
CREATE TABLE logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    ip TEXT NOT NULL,
    username TEXT,
    success INTEGER NOT NULL
);
```

---

## 3. Spécification des Endpoints de l'API

| Méthode | Route | Accès | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/register` | Public | Enregistrement d'un nouvel agent (`username`, `password`, optionnel `role`) |
| `GET` | `/register.html` | Public | Formulaire web d'enregistrement |
| `GET` | `/bat-computer` | Basic Auth | Console du Bat-Ordinateur (servie depuis `private/`) |
| `GET` | `/api/me` | Basic Auth | Informations de l'agent authentifié (`id`, `username`, `role`) |
| `GET` | `/api/secrets` | Basic Auth | Liste des équipements et gadgets tactiques |
| `POST` | `/api/reports` | Basic Auth | Enregistrement d'un rapport de mission |
| `GET` | `/api/reports` | Basic Auth | Historique des rapports (propres à l'agent ou globaux pour ADMIN) |
| `GET` | `/api/admin/logs` | ADMIN | Consultation des 50 dernières entrées d'audit |
| `GET` | `/logout` | Public | Fermeture de session et purge des identifiants |

---

## 4. TP2 - Le Système de Badges de la Batcave (Modernisation)

Le système Basic Auth transmettait les identifiants à chaque requête HTTP et ne permettait pas de révoquer un appareil spécifique sans changer le mot de passe. Alfred a exigé une modernisation : authentification par badge éphémère (Session ID signé via cookie HTTP-only `bat_identity`).

### 4.1 Architecture Modulaire
Le code monolithique `server.js` a été refactorisé selon une structure modulaire découplée :
- `config/database.js` : Initialisation SQLite, clés étrangères et tables relationnelles.
- `middlewares/authCheck.js` : Vigile `isAuthenticated` vérifiant `req.session.user` (renvoi 401 et redirection `/auth/login`).
- `middlewares/antiHijack.js` : Détection du vol de session par empreinte client IP + User-Agent (Bonus 2).
- `middlewares/checkRole.js` : Contrôle d'accès basé sur les rôles (RBAC).
- `routes/auth.js` : Routeur de session (`GET /auth/login`, `POST /auth/login`, `GET /auth/logout`).
- `routes/batcomputer.js` : Console Batcomputer servie depuis `views/bat-computer.html`.
- `routes/register.js` : Création de compte justicier avec validation stricte et promotion automatique du premier compte en `ADMIN`.
- `routes/reports.js` : Gestion des rapports de mission (personnels ou supervision globale pour l'ADMIN).
- `routes/secrets.js` : Arsenal tactique de Batman et profil de session.
- `routes/admin.js` : Console d'audit des flux de connexion (`GET /admin/audit` et `GET /admin/api/audit-logs`) (Bonus 3).
- `views/` : Interfaces HTML sécurisées servies hors du dossier public (`login.html`, `bat-computer.html`, `audit.html`).

### 4.2 Configuration et Sécurité des Cookies (`.env`)
Les secrets sont externalisés dans un fichier `.env` chargé via `dotenv` :
```env
PORT=3000
SESSION_SECRET=batcave_super_secret_session_key_2026_top_secret_bruce_wayne
```
Le cookie de session `bat_identity` est configuré avec des règles de sécurité strictes :
- **`name: "bat_identity"`** : Dissimule l'empreinte technologique Express/Connect.
- **`httpOnly: true`** : Interdit l'accès au cookie via les scripts JS clients (protection XSS).
- **`sameSite: "strict"`** : Bloque l'envoi du cookie lors de requêtes cross-site (protection CSRF).
- **`maxAge: 1800000`** : Expiration automatique après 30 minutes d'inactivité.

### 4.3 Fonctionnalités Bonus Implémentées
1. **Session Store Persistant SQLite (Bonus 1)** : Utilisation de `better-sqlite3-session-store` connecté sur l'instance SQLite. Les sessions survivent à un redémarrage du serveur Node sans forcer les agents à se reconnecter.
2. **Détection de Vol de Session (Anti-Hijacking - Bonus 2)** : L'IP et le User-Agent enregistrés au login sont vérifiés à chaque requête protégée. En cas de divergence, la session est détruite, le cookie effacé, l'incident consigné en `FRAUD` et la requête bloquée (403 Forbidden).
3. **Registre d'Audit et Console ADMIN (Bonus 3)** : La table `connexions_audit` journalise chaque `LOGIN`, `LOGOUT` et `FRAUD`. Une console dédiée `/admin/audit` offre un tableau de bord visuel filtrable en temps réel aux administrateurs.

### 4.4 Endpoints de l'API (TP2)

| Méthode | Route | Accès | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Public | Redirection intelligente vers `/bat-computer` ou `/auth/login` |
| `GET` | `/auth/login` | Public | Formulaire HTML d'identification (Tailwind Batcave) |
| `POST` | `/auth/login` | Public | Vérification identifiants, régénération anti-fixation, cookie `bat_identity` |
| `GET` | `/auth/logout` | Session | Destruction de session, purge du cookie et redirection |
| `POST` | `/register` | Public | Enregistrement d'un nouvel agent (Bcrypt, règle premier ADMIN) |
| `GET` | `/bat-computer` | Session | Interface sécurisée du Bat-Ordinateur |
| `GET` | `/api/me` | Session | Informations de l'agent connecté (`id`, `username`, `role`) |
| `GET` | `/api/secrets` | Session | Arsenal tactique de Batman |
| `GET` | `/api/reports` | Session | Consultation des rapports (tous si `ADMIN`, personnels sinon) |
| `POST` | `/api/reports` | Session | Enregistrement d'un rapport de mission |
| `GET` | `/admin/audit` | Session `ADMIN` | Interface web de la console de surveillance des badges |
| `GET` | `/admin/api/audit-logs` | Session `ADMIN` | Flux JSON des événements d'audit avec filtrage |

---

## 5. TP3 - Le Système de Jetons de la Batcave (Architecture Stateless)

Pour résoudre les crises de saturation mémoire et l'inconfort opérationnel de Batman lors des coupures de session en pleine mission, l'architecture évolue vers un modèle **stateless sécurisé** fondé sur le couple de jetons :
1. **`accessToken`** : Jetons JWT éphémères signés cryptographiquement (durée courte de 15 secondes pour les démonstrations de rotation).
2. **`refreshToken`** : Chaîne aléatoire cryptographique opaque valide 7 jours, persistée dans la table SQLite `refresh_tokens`.

### 5.1 Modélisation du Flux et Cycle de Vie (Étape 1)

Le schéma ci-dessous modélise le cycle complet de connexion, d'expiration, de rafraîchissement transparent en arrière-plan et de rejeu automatique ("Retry Pattern") :

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client (Frontend authFetch)
    participant API as API (Serveur Express)
    participant DB as DB (Base SQLite)

    alt 1. Connexion initiale
        Client->>API: POST /auth/login { username, password }
        API->>DB: Vérification Bcrypt & Stockage refreshToken
        DB-->>API: Enregistrement confirmé (7 jours)
        API-->>Client: 200 OK + Set-Cookie: token (JWT 15s) & refreshToken (7j HttpOnly)
    end

    alt 2. Requête normale avec JWT valide
        Client->>API: GET /api/me (Cookie: token valide)
        API->>API: Vérification cryptographique signature JWT
        API-->>Client: 200 OK (Données utilisateur)
    end

    alt 3. Expiration et Rafraîchissement transparent (Retry Pattern)
        Client->>API: GET /api/me (Cookie: token expiré)
        API-->>Client: 401 Unauthorized (TOKEN_EXPIRED)
        Note over Client: authFetch intercepte l'erreur 401 et suspend la requête
        Client->>API: POST /api/auth/refresh (Cookie: refreshToken)
        API->>DB: Contrôle validité refreshToken & Rotation (is_used = 1)
        DB-->>API: Jeton valide
        API-->>Client: 200 OK + Set-Cookie: token (Nouveau JWT 15s)
        Note over Client: Rejeu automatique de la requête initiale en arrière-plan
        Client->>API: GET /api/me (Nouveau Cookie: token)
        API-->>Client: 200 OK (Données délivrées sans coupure UX)
    end

    alt 4. Déconnexion et révocation d'urgence
        Client->>API: POST /auth/logout (Cookie: refreshToken)
        API->>DB: DELETE FROM refresh_tokens WHERE token = ?
        DB-->>API: Jeton révoqué en BDD
        API-->>Client: 200 OK + Clear-Cookie: token & refreshToken
    end
```

> [!NOTE]
> Le schéma technique haute résolution au format image est disponible à la racine du dépôt : [`tp3-architecture-flux.png`](../tp3-architecture-flux.png).

### 5.2 Architecture Stateless & Table des Jetons (Étape 2)
- Élimination de `express-session` au profit d'un modèle sans état basé sur `cookie-parser` et `jsonwebtoken`.
- Configuration de deux cookies sécurisés distincts (`HttpOnly`, `SameSite=Strict`, `secure: false` en environnement local) :
  - `token` : jeton d'accès JWT signé cryptographiquement (`expiresIn: "15s"`).
  - `refreshToken` : jeton opaque aléatoire généré par `crypto.randomBytes(64)` d'une durée de 7 jours.
- Schéma de persistance SQLite (`refresh_tokens`) :
  - `id` : identifiant unique auto-incrémenté.
  - `user_id` : clé étrangère liant le jeton à la table `users` (avec `ON DELETE CASCADE`).
  - `token` : valeur cryptographique unique du jeton.
  - `expires_at` : horodatage ISO de fin de validité.
  - `is_used` : drapeau binaire (0 ou 1) dédié à la détection de rejeu.

### 5.3 Rafraîchissement Transparent & Révocation d'Urgence (Étape 3)
- **Endpoint `POST /api/auth/refresh` (et `/auth/refresh`)** :
  - Récupère le `refreshToken` depuis les cookies HTTP-only.
  - Vérifie son existence et son statut en base de données.
  - En cas de validité : émet un nouvel `accessToken` JWT de 15 secondes.
  - En cas d'expiration : purge immédiate du token en base et retour `401 Unauthorized`.
- **Déconnexion sécurisée (`/auth/logout`)** :
  - Révocation physique immédiate du jeton en base (`DELETE FROM refresh_tokens WHERE token = ?`).
  - Suppression conjointe des deux cookies côté client.

### 5.4 Résilience Frontend : Le Pattern "Retry" (Étape 4)
Pour que Batman ne subisse aucune déconnexion intempestive en intervention lors de l'expiration du jeton de 15 secondes, la fonction wrapper `authFetch(url, options)` a été intégrée dans la console Bat-Ordinateur :
1. Exécution de la requête initiale.
2. Si le serveur renvoie un code `401 Unauthorized` (jeton d'accès expiré) :
   - Interception immédiate en tâche de fond.
   - Appel transparent de `POST /api/auth/refresh`.
   - Si le refresh réussit : la requête initiale est automatiquement rejouée et renvoie ses données comme si de rien n'était.
   - Si le refresh échoue (refreshToken expiré ou révoqué) : redirection vers `/auth/login`.

### 5.5 Modification Sécurisée du Mot de Passe selon les Directives ANSSI (Étape 5)
La route `POST /api/auth/change-password` impose une politique de sécurité stricte certifiée par l'ANSSI :
- Longueur minimale de **12 caractères**.
- Présence obligatoire d'au moins **une majuscule**, **une minuscule**, **un chiffre** et **un symbole spécial**.
- Différence obligatoire entre l'ancienne et la nouvelle clé.
- Vérification cryptographique de l'ancien mot de passe via `bcrypt.compare`.
- Interface visuelle interactive dans la console Bat-Ordinateur avec 4 jauges de conformité actualisées en temps réel à chaque frappe de clavier.

### 5.6 Challenges Bonus Implémentés

#### Challenge 1 : Rotation des Refresh Tokens & Détection de Réutilisation (*Reuse Detection*)
- **Rotation systématique** : à chaque sollicitation de `/refresh`, l'ancien jeton est marqué comme consommé (`is_used = 1`) et un nouveau couple de jetons est généré.
- **Détection d'attaque par rejeu** : si un pirate tente d'utiliser un jeton déjà consommé, le serveur détecte immédiatement une tentative de vol.
- **Sanction maximale** : révocation immédiate de **toutes les sessions actives** de l'agent en base (`DELETE FROM refresh_tokens WHERE user_id = ?`), consignation d'un log `FRAUD` et blocage 403.

#### Challenge 2 : Protocole 2FA pour les Commandes Critiques de la Batmobile
- Les commandes hautement sensibles de la Batmobile (`/api/batmobile/systems`) exigent une certification 2FA.
- Le jeton JWT émis au login possède le claim `is2FAVerified: false`.
- L'agent doit soumettre le code secret d'Alfred sur `POST /api/auth/verify-2fa`.
- En cas de succès, un nouveau JWT rehaussé avec `is2FAVerified: true` est délivré, déverrouillant le middleware `require2FA`.

#### Challenge 3 : Support Universel Bearer Token pour la Bat-Armure Mk-VII
- Les dispositifs IoT de terrain (comme la Bat-Armure) ne gèrent pas le stockage de cookies.
- Le middleware `checkJWT` extrait le jeton indifféremment depuis le cookie HTTP ou depuis l'en-tête standard `Authorization: Bearer <JWT>`.
- Route dédiée de télémétrie de l'armure : `GET /api/suit/status`.

### 5.7 Tableau Récapitulatif des Endpoints (TP3)

| Méthode | Route | Authentification requise | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/auth/login` | Public | Authentification, émission des cookies `token` (15s) et `refreshToken` (7j) |
| `POST` | `/api/auth/refresh` | Cookie `refreshToken` | Rotation des jetons et renouvellement de l'accessToken JWT |
| `POST` | `/auth/logout` | Cookie `refreshToken` | Révocation immédiate en BDD SQLite et purge des cookies |
| `POST` | `/api/auth/change-password` | JWT (`checkJWT`) | Mise à jour sécurisée de la clé selon les critères ANSSI |
| `POST` | `/api/auth/verify-2fa` | JWT (`checkJWT`) | Validation du second facteur 2FA (Code Alfred) pour la Batmobile |
| `GET` | `/api/me` | JWT (Cookie ou Bearer) | Restitution du profil de l'agent connecté |
| `GET` | `/api/secrets` | JWT (Cookie ou Bearer) | Consultation de l'arsenal tactique |
| `GET` | `/api/batmobile/systems` | JWT + 2FA (`require2FA`) | Commandes tactiques de la Batmobile (2FA certifié requis) |
| `GET` | `/api/suit/status` | JWT (Bearer ou Cookie) | Télémétrie en temps réel de la Bat-Armure Mk-VII |
| `GET` | `/bat-computer` | JWT (`checkJWT`) | Console centrale d'administration du Bat-Ordinateur |

---

## 6. TP4 - Opération Arkham Citadel (Mode Zéro-Confiance & 2FA TOTP)

Face aux attaques massives du Joker et du Sphinx, l'architecture du Bat-Ordinateur a été blindée en mode **Zéro-Confiance** :
- **En-têtes HTTP de sécurité** injectés globalement via **Helmet** (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`).
- **Verrouillage strict des cookies** (`httpOnly: true`, `sameSite: 'strict'`) et ajustement de l'espérance de vie du jeton d'accès à **15 minutes**.
- **Authentification Double Facteur (2FA TOTP)** obligatoire basée sur la norme RFC 6238 via `@otplib/preset-v11` et génération d'URI `otpauth://` avec QR Code Base64 via `qrcode`.
- **Politique Zéro-Confiance** sur `/login` : refus catégorique d'accès (code `403 Forbidden`) tant que la 2FA n'est pas activée, et arrêt à l'étape 1 (`requires2FA: true`) sans distribution préalable de jeton.
- **Validation finale 2FA (`/api/verify-2fa`)** délivrant les cookies de session uniquement après vérification mathématique du code à 6 chiffres.
- **Challenge 1 : Détection de vol et réutilisation de jetons de rafraîchissement (*Reuse Detection*)** avec purge immédiate de toutes les sessions actives.
- **Challenge 2 : Gestion fine des privilèges par Scopes OAuth2** (`checkScope`) protégeant les systèmes critiques (Batmobile, armurerie, rapports).
- **Architecture modulaire du routeur d'authentification** : découplage propre de `routes/auth.js` en sous-modules spécialisés (`routes/auth/login.js`, `twoFactor.js`, `tokens.js`, `password.js`, `helpers.js`) pour garantir une lisibilité et une maintenabilité optimales.

### 6.1 Diagramme de Flux d'Authentification Zéro-Confiance (MFA / 2FA)

```mermaid
sequenceDiagram
%%{init: {'theme': 'default'}}%%
    participant Client as Client (Navigateur / authFetch)
    participant API as API (Express / Middlewares)
    participant DB as DB (SQLite)

    Note over Client,DB: Scénario 1 : Première Connexion & Enrôlement 2FA Obligatoire (Zéro-Confiance)
    Client->>API: POST /auth/login {username, password}
    API->>DB: Vérification identifiants & statut 2FA
    DB-->>API: 2FA non active (two_factor_enabled = 0)
    API-->>Client: 403 Forbidden {requiresEnrollment: true} (Aucun jeton émis)
    Client->>API: POST /api/auth/2fa/setup {username}
    API->>API: Génération secret TOTP unique & QR Code Base64
    API->>DB: Sauvegarde secret temporaire (two_factor_enabled = 0)
    API-->>Client: 200 OK {secret, qrCode}
    Client->>API: POST /api/auth/2fa/confirm {username, code: "123456"}
    API->>API: Contrôle mathématique du code TOTP (otplib)
    API->>DB: UPDATE users SET two_factor_enabled = 1
    API-->>Client: 200 OK {success: true, two_factor_enabled: 1}

    Note over Client,DB: Scénario 2 : Connexion Récurrente avec 2FA Active (Double Verrou)
    Client->>API: POST /auth/login {username, password}
    API->>DB: Validation mot de passe & vérification 2FA
    DB-->>API: 2FA active (two_factor_enabled = 1)
    API-->>Client: 200 OK {requires2FA: true} (Arrêt étape 1, aucun jeton émis)
    Client->>API: POST /api/verify-2fa {username, code: "654321"}
    API->>API: Validation cryptographique du code TOTP
    API->>DB: Enregistrement refreshToken opaque
    API-->>Client: 200 OK + Cookies {token (15m), refreshToken (7j)}

    Note over Client,DB: Scénario 3 : Contrôle Fin des Privilèges par Scopes OAuth2
    Client->>API: GET /api/batmobile/systems (Cookie token)
    API->>API: Vérification présence du scope 'batmobile:control'
    alt Scope présent (ex: Batman)
        API-->>Client: 200 OK {status: "ACTIF", systems: {...}}
    else Scope manquant (ex: Nightwing)
        API-->>Client: 403 Forbidden {code: "INSUFFICIENT_SCOPE"}
    end
```

### 6.2 Tableau Récapitulatif des Endpoints (TP4)

| Méthode | Route | Protection requise | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/auth/login` | Public | Étape 1 : vérification mot de passe, rejet 403 si pas de 2FA, ou renvoi `requires2FA: true` |
| `POST` | `/api/auth/2fa/setup` | Public / Session | Initialisation 2FA, génération du secret TOTP et du QR Code Base64 |
| `POST` | `/api/auth/2fa/confirm` | Public / Session | Confirmation du premier code mobile et activation en base (`two_factor_enabled = 1`) |
| `POST` | `/api/verify-2fa` | Public / Session | Étape 2 : validation du code TOTP et émission des cookies `token` (15m) et `refreshToken` (7j) |
| `POST` | `/api/auth/refresh` | Cookie `refreshToken` | Rotation des jetons et détection de rejeu avec révocation en cascade |
| `POST` | `/auth/logout` | Cookie `refreshToken` | Révocation définitive en BDD et purge des cookies HTTP |
| `GET` | `/api/me` | JWT (`checkJWT`) | Restitution du profil et de la liste des scopes OAuth2 de l'agent |
| `GET` | `/api/secrets` | Scope `armory:weapons` | Consultation de l'arsenal tactique (contrôle par scope) |
| `GET` | `/api/batmobile/systems` | Scope `batmobile:control` | Commandes de la Batmobile (2FA certifié et scope requis) |
| `GET` | `/api/reports` | Scope `reports:read` | Consultation des rapports de mission selon les privilèges |
| `POST` | `/api/reports` | Scope `reports:write` | Enregistrement d'un nouveau rapport de mission sécurisé |
| `GET` | `/bat-computer` | JWT (`checkJWT`) | Console centrale d'administration du Bat-Ordinateur |

---

## 7. TP5 - Le Multivers de la Batcave (OAuth 2.0 & OIDC)

Pour fédérer les identités d'alliés externes sans recréer ni stocker leurs mots de passe, la Batcave implémente nativement le flux **OAuth 2.0 Authorization Code + PKCE (S256)** et **OpenID Connect** sans aucune librairie OAuth tierce (`passport`, `openid-client` ou SDK fournisseur exclus).

### 7.1 Architecture Modulaire TP5
- `services/cryptoService.js` : génération cryptographique de `code_verifier` (32 octets Base64URL), `code_challenge` (`Base64URL(SHA-256(verifier))`) et `state` anti-CSRF.
- `services/oauthService.js` : registre extensible `PROVIDERS` (**Google**, **Microsoft**, **Discord**), construction des URLs d'autorisation, échange back-channel `POST /token` (`application/x-www-form-urlencoded`), décodage d'`id_token` (OIDC) et appel `/api/users/@me` (Discord OAuth 2.0).
- `models/userModel.js` : gestion des sessions temporaires `oauth_sessions` (usage unique anti-rejeu) et `upsertUser` via `ON CONFLICT(provider, provider_id)`.
- `controllers/authController.js` & `routes/auth/oauth.js` : gestion de `/api/auth/login/:provider` et `/api/auth/callback/:provider`, interception propre du refus utilisateur (`?error=access_denied`), délivrance des cookies JWT Batcave (`token` 15 min + `refreshToken` 7 jours, `HttpOnly`, `SameSite=Strict`) et journalisation dans `connexions_audit`.
- `views/login.html` : ajout des 3 boutons de connexion fédérée (Google, Microsoft, Discord) sans aucun attribut `onclick` inline (compatible `script-src-attr 'none'` d'Helmet v8).

### 7.2 Modèle SQLite Anti-Collision Multi-Fournisseurs
- Table `oauth_sessions (state PRIMARY KEY, provider, code_verifier, created_at)` : stocke le `code_verifier` PKCE côté serveur et valide le `state` CSRF au callback avant suppression immédiate.
- Colonnes ajoutées sur `users` : `provider` (`'local'` par défaut), `provider_id`, `email`, `name`.
- Index unique composite `idx_users_provider_account ON users(provider, provider_id)` : un même identifiant numérique `12345` venant de Google, Microsoft et Discord crée bien **3 comptes distincts**, et toute reconnexion sur le même couple `(provider, provider_id)` met à jour `email` et `name` sans doublon.

### 7.3 Comparatif des 3 Fournisseurs (ordre identique à `.env.example`)

| Fournisseur | Protocole | Scopes | Récupération d'identité | Redirect URI exacte | Particularité gérée |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Google** | OpenID Connect | `openid profile email` | Décodage JWT `id_token` (`sub`, `email`, `name`) | `http://localhost:3000/api/auth/callback/google` | Consentement OAuth (mode Test -> utilisateurs tests requis) |
| **Microsoft** | OpenID Connect (Entra ID v2.0) | `openid profile email` | Décodage JWT `id_token` (`sub`/`oid`, `email`/`preferred_username`, `name`) | `http://localhost:3000/api/auth/callback/microsoft` | Fallback automatique sur `preferred_username` et `oid` ; copier la **Valeur** du secret client |
| **Discord** | OAuth 2.0 pur | `identify email` | Appel back-channel `GET /api/users/@me` avec `Bearer <access_token>` | `http://localhost:3000/api/auth/callback/discord` | Aucun `id_token` renvoyé par Discord ; sauvegarde obligatoire (*Save Changes*) des Redirects |

### 7.4 Diagramme de Flux OAuth 2.0 / OIDC avec PKCE

```mermaid
sequenceDiagram
%%{init: {'theme': 'default'}}%%
    participant Nav as Navigateur
    participant API as Batcave API
    participant DB as SQLite
    participant IdP as Fournisseur (Google / Microsoft / Discord)

    Note over Nav,IdP: 1. Initiation & PKCE S256
    Nav->>API: GET /api/auth/login/:provider
    API->>API: Génère state, code_verifier et code_challenge (SHA-256)
    API->>DB: INSERT oauth_sessions (state, provider, code_verifier)
    API-->>Nav: 302 Redirect vers IdP (?response_type=code&state&code_challenge&S256)

    Note over Nav,IdP: 2. Consentement utilisateur
    Nav->>IdP: Authentification et consentement
    alt Utilisateur clique Annuler
        IdP-->>Nav: 302 /api/auth/callback/:provider?error=access_denied
        Nav->>API: Callback avec error
        API->>DB: Purge state éventuel + log OAUTH_CANCELLED
        API-->>Nav: 302 /auth/login?error=...
    else Utilisateur accepte
        IdP-->>Nav: 302 /api/auth/callback/:provider?code=...&state=...
        Nav->>API: Callback avec code et state
        API->>DB: Vérifie state + provider, puis DELETE immédiat (usage unique)
        API->>IdP: POST /token (code, code_verifier, client_secret)
        IdP-->>API: tokens (id_token OIDC ou access_token Discord)
        opt Mode OAuth 2.0 pur (Discord)
            API->>IdP: GET /api/users/@me (Authorization: Bearer)
            IdP-->>API: Profil utilisateur JSON
        end
        API->>DB: Upsert users ON CONFLICT(provider, provider_id) + INSERT refresh_tokens
        API-->>Nav: 302 /bat-computer + Cookies token (15m) & refreshToken (7j)
    end
```

### 7.5 Tableau Récapitulatif des Endpoints (TP5)

| Méthode | Route | Protection | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/auth/login/:provider` | Public | Génère `state` + PKCE S256, persiste en `oauth_sessions` et redirige vers `google`, `microsoft` ou `discord` |
| `GET` | `/api/auth/callback/:provider` | Validation `state` + PKCE | Gère `?error=access_denied`, vérifie et supprime `state`, échange le `code`, upsert SQLite et émet les cookies JWT |

---

> [!NOTE]
> Pour les instructions d'installation, de lancement, la configuration détaillée des consoles développeurs (Google, Microsoft, Discord) et les procédures de validation (`tests/TP5.js`, cURL, navigateur), consultez le document racine [`DEVELOPMENT.md`](../DEVELOPMENT.md).

