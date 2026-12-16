# Guide de Développement et de Recette

Ce document rassemble les consignes techniques, les protocoles de validation et les normes de développement applicables au projet.

### Sommaire
- [1. Démarrage et Environnement Local](#1-démarrage-et-environnement-local)
- [2. Persistance, Rôles et Permissions](#2-persistance-rôles-et-permissions)
- [3. Procédures de Validation et Recette (TP1)](#3-procédures-de-validation-et-recette-tp1)
- [4. Procédures de Validation et Recette (TP2)](#4-procédures-de-validation-et-recette-tp2)
- [5. Procédures de Validation et Recette (TP3)](#5-procédures-de-validation-et-recette-tp3)
- [6. Procédures de Validation et Recette (TP4)](#6-procédures-de-validation-et-recette-tp4)
- [7. Procédures de Validation et Recette (TP5)](#7-procédures-de-validation-et-recette-tp5)
- [8. Conventions Git et Livrables](#8-conventions-git-et-livrables)

---

## 1. Démarrage et Environnement Local

### Dépendances et Lancement
```bash
# Accéder au module actif
cd batcave-security

# Copier le fichier d'environnement et installer les dépendances (sans compilation native inutile)
cp .env.example .env
npm ci --ignore-scripts

# Démarrage avec rechargement automatique
npm start
```
Le serveur est accessible sur `http://localhost:3000`.

### Formatage du Code
Le projet utilise Prettier avec les règles suivantes définies dans `.prettierrc` :
- Tabulations réelles (`useTabs: true`) équivalant visuellement à 4 espaces (`tabWidth: 4`).
- Doubles quotes (`singleQuote: false`).
- Fin de ligne au format LF (`endOfLine: "lf"`).

```bash
# Vérifier et reformater l'ensemble des fichiers
npm run format
```

---

## 2. Persistance, Rôles et Permissions

### Emplacement de la Base de Données
Les comptes créés sont persistés localement dans le fichier SQLite :
- **Fichier** : [`batcave-security/database.db`](./batcave-security/database.db)
- **Table** : `users` (`id`, `username`, `password`, `role`)

### Définition des Rôles et Attribution des Permissions
Le système gère trois niveaux d'accréditation :

| Rôle | Attribution | Permissions et Accès |
| :--- | :--- | :--- |
| **`ADMIN`** | **Automatique pour le 1ᵉʳ compte créé**, ou sélectionné à l'inscription | Accès complet sans restriction : console, arsenal, lecture de **tous les rapports de mission** et consultation exclusive des **journaux d'audit** (`/api/admin/logs`). |
| **`ASSISTANT`** | Sélectionnable sur `/register.html` ou via l'API | Accès aux pages opérationnelles configurées (console `/bat-computer`, arsenal `/api/secrets`). Rejet `403 : Accès refusé` sur les logs d'audit. |
| **`JUSTICIER`** | Rôle standard par défaut | Accès console, arsenal, rédaction et consultation de **ses propres rapports** uniquement. Rejet `403 : Accès refusé` sur les fonctions d'administration. |

### Modification manuelle des rôles (SQLite Viewer)
Pour modifier les droits d'un compte existant ou vérifier les mots de passe hachés :
1. Installer l'extension VS Code **[SQLite Viewer](https://marketplace.visualstudio.com/items?itemName=qwtel.sqlite-viewer)** (`qwtel.sqlite-viewer`).
2. Ouvrir le fichier `database.db` dans l'éditeur.
3. Modifier directement la valeur de la colonne `role` (`ADMIN`, `ASSISTANT` ou `JUSTICIER`) sur la ligne de l'utilisateur concerné.

---

## 3. Procédures de Validation et Recette (TP1)

La validation du TP1 peut être exécutée de manière entièrement automatisée ou manuellement selon trois méthodes distinctes :

### Validation Automatisée
Un banc d'essais complet testant l'intégralité des 19 critères est disponible à la racine :
```bash
node tests/TP1.js
```

### Méthode 1 : Navigateur Web (Dialogue natif)
1. Ouvrir `http://localhost:3000/register.html` pour créer un premier compte (qui devient automatiquement `ADMIN`, ex. : `bruce` / `WaynePass123!`).
2. Accéder à `http://localhost:3000/bat-computer`.
3. Le navigateur intercepte le code `401 Unauthorized` et l'en-tête `WWW-Authenticate` pour ouvrir sa boîte de dialogue native.
4. Renseigner l'identifiant et le mot de passe pour afficher le tableau de bord avec les journaux d'audit visibles pour l'ADMIN.

### Méthode 2 : Outil externe (Postman, Thunder Client ou OpenAPI)
1. Créer une requête `GET` ciblant `http://localhost:3000/api/secrets`.
2. Dans l'onglet **Authorization**, choisir **Basic Auth** et renseigner les identifiants.
3. Constater l'envoi de l'en-tête `Authorization: Basic <base64>` et la réponse `200 OK` contenant le tableau JSON de l'arsenal.

### Méthode 3 : Ligne de commande cURL
Tester l'accès direct via le terminal :
```bash
curl -i -u "bruce:WaynePass123!" http://localhost:3000/api/secrets
```
La réponse doit inclure le code `200 OK` et le JSON des équipements.

### Test de la Protection Anti Force Brute
Effectuer 3 tentatives erronées consécutives :
```bash
curl -i -u "bruce:mauvais_pass" http://localhost:3000/api/secrets
curl -i -u "bruce:mauvais_pass" http://localhost:3000/api/secrets
curl -i -u "bruce:mauvais_pass" http://localhost:3000/api/secrets
```
La 4ᵉ tentative doit retourner un code `429 Too Many Requests` avec l'indication du temps de blocage (30 secondes).

---

## 4. Procédures de Validation et Recette (TP2)

La validation du TP2 s'appuie sur le système de badges éphémères (cookies de session signés `bat_identity`).

### Validation Automatisée
Un banc de test automatisé validant l'intégralité des 13 scénarios requis et les 3 bonus est exécutable à la racine :
```bash
# S'assurer que le serveur est démarré (cd batcave-security && npm start)
node tests/TP2.js
```

### Méthode 1 : Parcours Navigateur Web
1. Ouvrir `http://localhost:3000/auth/login`.
2. Soumettre les identifiants d'un agent préalablement créé.
3. Vérifier dans les DevTools (onglet Application / Stockage -> Cookies) la présence du cookie `bat_identity` avec les drapeaux `HttpOnly` et `SameSite=Strict`.
4. Accéder au Bat-Ordinateur (`http://localhost:3000/bat-computer`).
5. Cliquer sur "Déconnexion" (`/auth/logout`) et constater la suppression immédiate du cookie et le retour au formulaire de login.
6. Si connecté avec un compte `ADMIN` (ex. `bruce`), cliquer sur "Audit Connexions" pour accéder à la console de surveillance `/admin/audit`.

### Méthode 2 : Ligne de commande cURL avec Cookie-Jar
```bash
# 1. Connexion et sauvegarde du cookie
curl -i -c cookies.txt -A "Mozilla/5.0" -X POST http://localhost:3000/auth/login \
     -H "Content-Type: application/json" \
     -d '{"username":"bruce","password":"WaynePassword123!"}'

# 2. Accès à la console protégée avec le cookie
curl -i -b cookies.txt -A "Mozilla/5.0" http://localhost:3000/bat-computer

# 3. Test Anti-Hijacking : Rejeu avec un autre User-Agent -> 403 Forbidden
curl -i -b cookies.txt -A "Joker-Browser/1.0" http://localhost:3000/api/me

# 4. Déconnexion propre
curl -i -b cookies.txt -c cookies.txt http://localhost:3000/auth/logout
```

---

## 5. Procédures de Validation et Recette (TP3)

La validation du TP3 porte sur l'architecture stateless à jetons (JWT + Refresh Token persistant), le pattern Retry frontend, la politique de mot de passe ANSSI et les trois challenges bonus.

### Validation Automatisée
Un banc d'essais officiel validant l'intégralité des 14 scénarios techniques est disponible à la racine du projet :
```bash
# S'assurer que le serveur est démarré (cd batcave-security && npm start)
node tests/TP3.js
```

### Méthode 1 : Parcours Navigateur Web
1. Ouvrir `http://localhost:3000/auth/login`.
2. Soumettre les identifiants d'un agent (ex. : `bruce` / `WaynePassword123!`).
3. Constater dans les DevTools (Stockage -> Cookies) l'émission simultanée de :
   - `token` : jeton d'accès JWT de courte durée (15 secondes).
   - `refreshToken` : jeton opaque de longue durée (7 jours).
4. Patienter 16 secondes sur la console du Bat-Ordinateur (`/bat-computer`) pour laisser expirer le jeton d'accès.
5. Effectuer une action (ex. : rédiger un nouveau rapport de mission ou charger les données) : aucune coupure n'est visible pour l'utilisateur grâce au wrapper `authFetch` qui intercepte l'erreur 401 et renouvelle le token en arrière-plan.
6. Tester la section "Mise à Jour de la Clé de Sécurité (Directive ANSSI)" : saisir un mot de passe et observer la validation visuelle en direct des 4 indicateurs (longueur $\ge 12$, majuscule, minuscule, chiffre, symbole spécial).
7. Cliquer sur "Déconnexion" (`/auth/logout`) : les cookies sont supprimés et le `refreshToken` est immédiatement purgé de la table SQLite `refresh_tokens`.

### Méthode 2 : Ligne de commande cURL (Cycle JWT & Challenges)
```bash
# 1. Connexion et stockage des cookies token et refreshToken
curl -i -c cookies_tp3.txt -A "Mozilla/5.0" -X POST http://localhost:3000/auth/login \
     -H "Content-Type: application/json" \
     -d '{"username":"bruce","password":"WaynePassword123!"}'

# 2. Accès avec accessToken valide (200 OK)
curl -i -b cookies_tp3.txt -A "Mozilla/5.0" http://localhost:3000/api/me

# 3. Attente d'expiration (16 secondes) et constat de l'erreur 401
sleep 16
curl -i -b cookies_tp3.txt -A "Mozilla/5.0" http://localhost:3000/api/me

# 4. Renouvellement avec rotation du Refresh Token (Challenge 1)
curl -i -b cookies_tp3.txt -c cookies_tp3.txt -A "Mozilla/5.0" -X POST http://localhost:3000/api/auth/refresh

# 5. Détection de réutilisation frauduleuse (Reuse Detection) : rejeu de l'ancien refreshToken
# Entraîne une réponse 403 Forbidden et la révocation de toutes les sessions de l'agent

# 6. Activation du protocole 2FA Batmobile (Challenge 2)
curl -i -b cookies_tp3.txt -c cookies_tp3.txt -A "Mozilla/5.0" -X POST http://localhost:3000/api/auth/verify-2fa \
     -H "Content-Type: application/json" \
     -d '{"code":"BAT-2026"}'

# 7. Accès aux commandes de la Batmobile déverrouillé
curl -i -b cookies_tp3.txt -A "Mozilla/5.0" http://localhost:3000/api/batmobile/systems

# 8. Support Bearer pour Bat-Armure (Challenge 3 - sans aucun cookie)
curl -i -H "Authorization: Bearer <VOTRE_JWT>" http://localhost:3000/api/suit/status
```

---

## 6. Procédures de Validation et Recette (TP4)

La validation du TP4 repose sur le mode **Zéro-Confiance**, le durcissement applicatif via **Helmet** et la barrière **2FA TOTP (Google Authenticator / RFC 6238)**.

### Méthode 1 : Banc d'Essais Automatisé (100% de couverture)
Le banc d'essais teste 37 assertions couvrant l'ensemble des scénarios critiques :
```bash
node tests/TP4.js
```

### Méthode 2 : Ligne de commande cURL (Flux Zéro-Confiance & Double Facteur)
```bash
# 1. Vérification des en-têtes Helmet (nosniff, SAMEORIGIN, CSP)
curl -i http://localhost:3000/auth/login

# 2. Tentative de connexion sans 2FA (Rejet 403 Forbidden immédiat)
curl -i -X POST http://localhost:3000/auth/login \
     -H "Content-Type: application/json" \
     -d '{"username":"nouvel_agent","password":"ValidPassword123!"}'

# 3. Initialisation de l'enrôlement 2FA (génération du secret TOTP et du QR Code)
curl -i -X POST http://localhost:3000/api/auth/2fa/setup \
     -H "Content-Type: application/json" \
     -d '{"username":"nouvel_agent"}'

# 4. Confirmation de la 2FA avec le premier code TOTP à 6 chiffres
curl -i -X POST http://localhost:3000/api/auth/2fa/confirm \
     -H "Content-Type: application/json" \
     -d '{"username":"nouvel_agent","code":"123456"}'

# 5. Connexion Étape 1 : renvoi de requires2FA: true sans cookie token
curl -i -X POST http://localhost:3000/auth/login \
     -H "Content-Type: application/json" \
     -d '{"username":"nouvel_agent","password":"ValidPassword123!"}'

# 6. Validation Finale Étape 2 : émission des cookies token (15m) et refreshToken (7j)
curl -i -c cookies_tp4.txt -X POST http://localhost:3000/api/verify-2fa \
     -H "Content-Type: application/json" \
     -d '{"username":"nouvel_agent","code":"654321"}'

# 7. Contrôle fin des privilèges par Scopes OAuth2
# Accès refusé si le scope requis est absent du jeton (403 Forbidden INSUFFICIENT_SCOPE)
curl -i -b cookies_tp4.txt http://localhost:3000/api/batmobile/systems
```

---

## 7. Procédures de Validation et Recette (TP5)

La validation du TP5 porte sur l'authentification fédérée **OAuth 2.0 & OpenID Connect (Authorization Code Flow + PKCE S256)** implémentée nativement (sans librairie externe) pour **Google**, **Microsoft** et **Discord**.

### Configuration des fournisseurs OAuth 2.0 / OIDC (Google, Microsoft, Discord)

Avant de tester la connexion réelle dans le navigateur, copiez `batcave-security/.env.example` vers `batcave-security/.env`, puis créez une application OAuth dans chaque portail développeur souhaité.

> [!IMPORTANT]
> Les fournisseurs imposent une **correspondance exacte au caractère près** entre l'URI de redirection déclarée dans leur console et celle envoyée par le serveur (`http://`, `localhost:3000`, aucun `/` final). Une divergence minimale déclenche une erreur `redirect_uri_mismatch` ou « redirect_uri OAuth2 non valide ».

#### Récapitulatif des Redirect URIs (ordre identique à `.env.example`)

| Fournisseur | Protocole | Redirect URI exacte à déclarer | Variables `.env` à renseigner |
| :--- | :--- | :--- | :--- |
| **Google** | OpenID Connect | `http://localhost:3000/api/auth/callback/google` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` |
| **Microsoft** | OpenID Connect (Entra ID v2.0) | `http://localhost:3000/api/auth/callback/microsoft` | `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` |
| **Discord** | OAuth 2.0 pur | `http://localhost:3000/api/auth/callback/discord` | `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` |

#### 1. Google (OpenID Connect)
1. Ouvrez la **[Google Cloud Console](https://console.cloud.google.com/)** et sélectionnez ou créez un projet.
2. Dans **API et services > Écran de consentement OAuth** (ou *Google Auth Platform*), configurez un type d'utilisateur **Externe**. Si l'application reste en mode *Test*, ajoutez votre adresse Google dans la liste des **Utilisateurs tests**.
3. Dans **API et services > Identifiants**, cliquez sur **Créer des identifiants > ID client OAuth** et choisissez le type **Application Web**.
4. Dans la section **URI de redirection autorisés**, ajoutez exactement :
   ```text
   http://localhost:3000/api/auth/callback/google
   ```
5. Enregistrez, puis copiez l'**ID client** et le **Code secret du client** dans `batcave-security/.env` (`GOOGLE_CLIENT_ID` et `GOOGLE_CLIENT_SECRET`).
6. **Spécificité technique :** Google renvoie un `id_token` JWT OIDC (scopes `openid profile email`) contenant `sub`, `email` et `name`, décodé directement côté serveur.

#### 2. Microsoft Entra ID v2.0 (OpenID Connect)
1. Ouvrez le **[Portail Azure / Microsoft Entra](https://portal.azure.com/)** et allez dans **Microsoft Entra ID > Inscriptions d'applications > Nouvelle inscription**.
2. Donnez un nom à l'application et sélectionnez comme types de comptes pris en charge : **Comptes dans un annuaire organisationnel quelconque et comptes Microsoft personnels** (requis pour les endpoints `/common/oauth2/v2.0/...`).
3. Dans **URI de redirection**, choisissez la plateforme **Web** et saisissez exactement :
   ```text
   http://localhost:3000/api/auth/callback/microsoft
   ```
4. Après création, copiez l'**ID d'application (client)** depuis la vue d'ensemble dans `MICROSOFT_CLIENT_ID`.
5. Allez dans **Certificats et secrets > Secrets client > Nouveau secret client**, créez un secret et copiez sa **Valeur** (et non l'*ID du secret*) dans `MICROSOFT_CLIENT_SECRET`.
6. **Spécificité technique :** Microsoft renvoie un `id_token` OIDC (scopes `openid profile email`). Selon le type de compte, l'adresse email peut être absente du claim `email` et fournie dans `preferred_username` : `oauthService.js` gère automatiquement ce fallback (`payload.email || payload.preferred_username`) ainsi que `payload.sub || payload.oid`.

#### 3. Discord (OAuth 2.0)
1. Ouvrez le **[Discord Developer Portal](https://discord.com/developers/applications)**, créez une application (**New Application**) puis ouvrez l'onglet **OAuth2** dans le menu de gauche.
2. Dans la section **Redirects**, cliquez sur **Add Redirect** et saisissez exactement :
   ```text
   http://localhost:3000/api/auth/callback/discord
   ```
3. Cliquez impérativement sur **Save Changes** en bas de la page (sans sauvegarde, Discord rejette la requête avec *« redirect_uri OAuth2 non valide »*).
4. Dans **Client information**, copiez le **Client ID** dans `DISCORD_CLIENT_ID`, puis cliquez sur **Reset Secret** pour récupérer le **Client Secret** et le placer dans `DISCORD_CLIENT_SECRET`.
5. **Spécificité technique :** Contrairement à Google et Microsoft, Discord implémente uniquement **OAuth 2.0** (scopes `identify email`) et ne renvoie pas d'`id_token`. Après l'échange du code, `oauthService.js` effectue un second appel authentifié `GET https://discord.com/api/users/@me` avec `Authorization: Bearer <access_token>` pour récupérer `id`, `global_name`/`username` et `email`.

> [!NOTE]
> Les fournisseurs laissés à `a_completer` dans `.env` ne font pas crasher le serveur : un clic sur leur bouton redirige proprement vers `/auth/login?error=...` avec un message explicite.

### Méthode 1 : Banc d'Essais Automatisé (46 assertions)
Le banc d'essais du TP5 est 100 % autonome (aucun accès Internet ni secret réel requis) : il démarre l'application sur le port `3457` et un serveur mock OAuth 2.0 / OIDC sur le port `3458` :
```bash
node tests/TP5.js
```
Il valide PKCE S256, les redirections `302`, la persistance et la purge anti-rejeu de `oauth_sessions`, la gestion de `?error=access_denied`, la protection CSRF sur `state`, les flux complets Google/Microsoft/Discord, les cookies `HttpOnly` / `SameSite=Strict`, l'accès à `/api/me`, l'anti-collision multi-fournisseurs (même `provider_id` chez 3 fournisseurs -> 3 comptes distincts) et l'upsert `ON CONFLICT`.

### Méthode 2 : Parcours Navigateur Web (Connexion fédérée & Annulation)
1. Démarrer le serveur (`cd batcave-security && npm start`) après avoir configuré au moins un fournisseur dans `.env`.
2. Ouvrir `http://localhost:3000/auth/login` avec les DevTools ouverts (`F12`, onglets **Network** et **Application > Cookies**).
3. Cliquer sur **Se connecter avec Google**, **Microsoft** ou **Discord** :
   - Observer la redirection `302` incluant `response_type=code`, `state`, `code_challenge` et `code_challenge_method=S256`.
   - Cliquer sur **Annuler** chez le fournisseur pour vérifier le retour propre sur `/auth/login?error=...` sans erreur serveur.
   - Recommencer en acceptant l'autorisation : redirection automatique vers `/bat-computer` avec émission des cookies `token` (15 min) et `refreshToken` (7 jours), tous deux marqués `HttpOnly` et `SameSite=Strict`.
4. Inspecter `database.db` dans *SQLite Viewer* :
   - La table `oauth_sessions` a bien consommé et supprimé le `state` utilisé.
   - La table `users` contient l'utilisateur fédéré avec `provider`, `provider_id`, `email`, `name` et un mot de passe non utilisable localement (`!OAUTH2_EXTERNAL_ACCOUNT!`).
   - La table `connexions_audit` trace l'événement `OAUTH_LOGIN_<PROVIDER>` (ou `OAUTH_CANCELLED`).

---

## 8. Conventions Git et Livrables

- **Branche principale** : `master`
- **Branches de travail** : `tp<numero>-<theme>` (ex. : `tp5-multivers-batcave`)
- **Releases** : Tags annotés SemVer (`v1.0.0`, `v2.0.0`, `v3.0.0`, `v4.0.0`, `v5.0.0`)
- **Documentation** : Mise à jour conjointe du `README.md` racine, du `README.md` du TP, du `DEVELOPMENT.md` et du `CHANGELOG.md`.

