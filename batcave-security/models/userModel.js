// Modèle de persistance pour les sessions OAuth 2.0 / OIDC et les comptes fédérés
const db = require("../config/database");

// Enregistre temporairement le couple state / code_verifier avant redirection
function saveOAuthSession(state, provider, codeVerifier) {
	const stmt = db.prepare(
		"INSERT INTO oauth_sessions (state, provider, code_verifier) VALUES (?, ?, ?)",
	);
	stmt.run(state, provider, codeVerifier);
}

// Récupère une session OAuth en attente via son jeton state
function getOAuthSession(state) {
	return db
		.prepare("SELECT state, provider, code_verifier FROM oauth_sessions WHERE state = ?")
		.get(state);
}

// Supprime immédiatement une session OAuth (usage unique anti-rejeu)
function deleteOAuthSession(state) {
	db.prepare("DELETE FROM oauth_sessions WHERE state = ?").run(state);
}

// Crée ou met à jour un utilisateur fédéré sans collision entre fournisseurs
function upsertUser({ provider, providerId, email, name }) {
	const normalizedProvider = String(provider).toLowerCase().trim();
	const normalizedProviderId = String(providerId).trim();
	const username = `${normalizedProvider}_${normalizedProviderId}`;

	const totalUsers = db.prepare("SELECT COUNT(*) as count FROM users").get().count;
	const role = totalUsers === 0 ? "ADMIN" : "JUSTICIER";

	const stmt = db.prepare(`
		INSERT INTO users (username, password, role, provider, provider_id, email, name)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(provider, provider_id) DO UPDATE SET
			email = excluded.email,
			name = excluded.name
	`);

	stmt.run(
		username,
		"!OAUTH2_EXTERNAL_ACCOUNT!",
		role,
		normalizedProvider,
		normalizedProviderId,
		email || null,
		name || null,
	);

	return db
		.prepare("SELECT * FROM users WHERE provider = ? AND provider_id = ?")
		.get(normalizedProvider, normalizedProviderId);
}

module.exports = {
	saveOAuthSession,
	getOAuthSession,
	deleteOAuthSession,
	upsertUser,
};
