# IWJ4 - ProtoAuth : Protocoles et Architectures d'Authentification

Projet pédagogique dédié à l'étude et à l'implémentation progressive de différents mécanismes d'authentification et d'autorisation dans des architectures applicatives modernes.

### Sommaire
- [Sommaire des Travaux Pratiques](#sommaire-des-travaux-pratiques)
- [Démarrage Rapide](#démarrage-rapide)
- [Conventions du projet](#conventions-du-projet)
- [Prérequis et environnement d'exécution](#prérequis-et-environnement-dexécution)

---

## Sommaire des Travaux Pratiques

| TP | Module | Thématique principale | Branche de référence | Statut |
| :--- | :--- | :--- | :--- | :--- |
| **TP1** | `batcave-security` | Basic Auth, Bcrypt, persistance SQLite, RBAC & audit | `tp1-securite-batcave` | Terminé (`v1.0.0`) |
| **TP2** | `batcave-security` | Badges de session (cookie signé `bat_identity`), SQLite Store, Anti-Hijacking & Registre d'audit | `tp2-systeme-badges` | Terminé (`v2.0.0`) |
| **TP3** | `batcave-security` | Modèle stateless JWT, Refresh Tokens persistants, Retry Pattern frontend, directives ANSSI, Rotation & 2FA | `tp3-systeme-jetons` | Terminé (`v3.0.0`) |
| **TP4** | `batcave-security` | Opération Arkham Citadel : Zéro-Confiance, Helmet, 2FA TOTP (RFC 6238), Scopes OAuth2 | `tp4-operation-arkham-citadel` | Terminé (`v4.0.0`) |
| **TP5** | `batcave-security` | Multivers Batcave : OAuth 2.0 & OpenID Connect natif avec PKCE S256 (Google, Microsoft, Discord) | `tp5-multivers-batcave` | Terminé (`v5.0.0`) |

---

## Démarrage Rapide

```bash
# Se positionner sur le module
cd batcave-security

# Copier le fichier d'environnement et installer les dépendances (sans compilation native inutile)
cp .env.example .env
npm ci --ignore-scripts

# Démarrer le serveur
npm start
```
Le serveur écoute par défaut sur [http://localhost:3000](http://localhost:3000).

### Lancement des bancs d'essais automatisés
```bash
# Exécuter le banc d'essais officiel du TP5 (OAuth 2.0 / OIDC + PKCE + anti-collision)
node tests/TP5.js

# Exécuter le banc d'essais officiel du TP4 (37 assertions validées - 100%)
node tests/TP4.js

# Exécuter le banc d'essais officiel du TP3 (14 scénarios validés)
node tests/TP3.js

# Exécuter le banc d'essais du TP2 (13 scénarios validés)
node tests/TP2.js

# Exécuter le banc d'essais du TP1
node tests/TP1.js
```

Pour les détails d'exécution, de recettes et les protocoles de tests (cURL, Postman, navigateur), consultez le [Guide de Développement](DEVELOPMENT.md).

---

## Conventions du projet

### Gestion des branches
- **Branche principale** : `master` (code stable et versions taguées).
- **Branches thématiques** : `tp<numero>-<theme>` (ex. : `tp1-securite-batcave`). Chaque TP est développé de façon isolée puis synchronisé de manière linéaire avec `master`.

### Versionnement et releases
Le projet respecte les spécifications [Semantic Versioning 2.0.0](https://semver.org/).
- Chaque rendu ou version stable fait l'objet d'un tag Git annoté (`vX.0.0` pour un TP finalisé, `vX.Y.0` pour un jalon intermédiaire).
- L'historique des changements est tracé dans le fichier [`CHANGELOG.md`](./CHANGELOG.md).

### Documentation attendue
Chaque module / TP comprend :
1. Ce `README.md` global à la racine du dépôt.
2. Un `README.md` dédié dans le sous-dossier du TP détaillant le fonctionnement technique, les endpoints et l'architecture fonctionnelle.
3. Le suivi des modifications consigné dans [`CHANGELOG.md`](./CHANGELOG.md).
4. Le guide de test et de recette dans [`DEVELOPMENT.md`](./DEVELOPMENT.md).

---

## Prérequis et environnement d'exécution
- **Node.js** : v20+ (testé sur v24)
- **Gestionnaire de paquets** : npm
- **Base de données embarquée** : SQLite via `better-sqlite3`
