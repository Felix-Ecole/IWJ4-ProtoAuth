// Registre extensible des fournisseurs OAuth 2.0 / OIDC (limité ici à Google, Microsoft, Discord)
// Note critique IA (Étape 2 TP5) : Lors de l'intégration assistée par IA, un piège classique consiste
// à traiter tous les fournisseurs comme de l'OpenID Connect pur et à tenter de décoder un `id_token`
// pour Discord. Or Discord implémente uniquement OAuth 2.0 (autorisation) et ne renvoie pas d'id_token :
// il exige un second appel authentifié (Bearer) sur /api/users/@me pour récupérer l'identité.
// De même, Microsoft Entra ID v2.0 renvoie parfois l'email dans `preferred_username` plutôt que `email`.

const PROVIDERS = {
	google: () => ({
		name: "google",
		mode: "oidc",
		authEndpoint:
			process.env.GOOGLE_AUTH_ENDPOINT || "https://accounts.google.com/o/oauth2/v2/auth",
		tokenEndpoint: process.env.GOOGLE_TOKEN_ENDPOINT || "https://oauth2.googleapis.com/token",
		redirectUri:
			process.env.GOOGLE_REDIRECT_URI || "http://localhost:3000/api/auth/callback/google",
		clientId: process.env.GOOGLE_CLIENT_ID || "",
		clientSecret: process.env.GOOGLE_CLIENT_SECRET || "",
		scope: "openid profile email",
	}),
	microsoft: () => ({
		name: "microsoft",
		mode: "oidc",
		authEndpoint:
			process.env.MICROSOFT_AUTH_ENDPOINT ||
			"https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		tokenEndpoint:
			process.env.MICROSOFT_TOKEN_ENDPOINT ||
			"https://login.microsoftonline.com/common/oauth2/v2.0/token",
		redirectUri:
			process.env.MICROSOFT_REDIRECT_URI ||
			"http://localhost:3000/api/auth/callback/microsoft",
		clientId: process.env.MICROSOFT_CLIENT_ID || "",
		clientSecret: process.env.MICROSOFT_CLIENT_SECRET || "",
		scope: "openid profile email",
	}),
	discord: () => ({
		name: "discord",
		mode: "oauth2",
		authEndpoint: process.env.DISCORD_AUTH_ENDPOINT || "https://discord.com/oauth2/authorize",
		tokenEndpoint: process.env.DISCORD_TOKEN_ENDPOINT || "https://discord.com/api/oauth2/token",
		userInfoEndpoint:
			process.env.DISCORD_USERINFO_ENDPOINT || "https://discord.com/api/users/@me",
		redirectUri:
			process.env.DISCORD_REDIRECT_URI || "http://localhost:3000/api/auth/callback/discord",
		clientId: process.env.DISCORD_CLIENT_ID || "",
		clientSecret: process.env.DISCORD_CLIENT_SECRET || "",
		scope: "identify email",
	}),
};

// Retourne la configuration dynamique du fournisseur ou null s'il n'est pas enregistré
function getProviderConfig(providerName) {
	const key = String(providerName || "")
		.toLowerCase()
		.trim();
	const factory = PROVIDERS[key];
	return factory ? factory() : null;
}

// Construit l'URL d'autorisation OAuth 2.0 / OIDC avec PKCE (S256) et state CSRF
function getAuthUrl(providerName, state, codeChallenge) {
	const config = getProviderConfig(providerName);
	if (!config) {
		throw new Error(`Fournisseur OAuth inconnu : ${providerName}`);
	}

	const url = new URL(config.authEndpoint);
	url.searchParams.append("client_id", config.clientId);
	url.searchParams.append("redirect_uri", config.redirectUri);
	url.searchParams.append("response_type", "code");
	url.searchParams.append("scope", config.scope);
	url.searchParams.append("state", state);
	url.searchParams.append("code_challenge", codeChallenge);
	url.searchParams.append("code_challenge_method", "S256");

	return url.toString();
}

// Échange le code d'autorisation contre les jetons auprès du serveur d'autorisation (back-channel)
async function exchangeCodeForTokens(providerName, code, codeVerifier) {
	const config = getProviderConfig(providerName);
	if (!config) {
		throw new Error(`Fournisseur OAuth inconnu : ${providerName}`);
	}

	const body = new URLSearchParams({
		client_id: config.clientId,
		client_secret: config.clientSecret,
		code,
		grant_type: "authorization_code",
		redirect_uri: config.redirectUri,
		code_verifier: codeVerifier,
	});

	const response = await fetch(config.tokenEndpoint, {
		method: "POST",
		headers: {
			"Content-Type": "application/x-www-form-urlencoded",
			"Accept": "application/json",
		},
		body,
	});

	if (!response.ok) {
		const details = await response.text();
		throw new Error(
			`Échec de l'échange de code (${config.name}) : ${response.status} ${details}`,
		);
	}

	return response.json();
}

// Décode le payload Base64URL d'un id_token JWT OIDC
function decodeIdToken(idToken) {
	if (!idToken || typeof idToken !== "string") {
		throw new Error("Jeton id_token manquant dans la réponse du fournisseur.");
	}
	const parts = idToken.split(".");
	if (parts.length < 2) {
		throw new Error("Format de jeton id_token invalide.");
	}
	return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
}

// Normalise le profil utilisateur selon le protocole du fournisseur (OIDC vs OAuth 2.0 pur)
async function getUserProfile(providerName, tokens) {
	const config = getProviderConfig(providerName);
	if (!config) {
		throw new Error(`Fournisseur OAuth inconnu : ${providerName}`);
	}

	if (config.name === "google") {
		const payload = decodeIdToken(tokens.id_token);
		return {
			provider: "google",
			providerId: String(payload.sub),
			email: payload.email || null,
			name: payload.name || payload.email || "Agent Google",
		};
	}

	if (config.name === "microsoft") {
		const payload = decodeIdToken(tokens.id_token);
		return {
			provider: "microsoft",
			providerId: String(payload.sub || payload.oid),
			email: payload.email || payload.preferred_username || null,
			name: payload.name || payload.preferred_username || "Agent Microsoft",
		};
	}

	if (config.name === "discord") {
		if (!tokens.access_token) {
			throw new Error("Jeton access_token manquant pour l'appel profil Discord.");
		}
		const response = await fetch(config.userInfoEndpoint, {
			headers: {
				Authorization: `Bearer ${tokens.access_token}`,
				Accept: "application/json",
			},
		});

		if (!response.ok) {
			const details = await response.text();
			throw new Error(`Échec récupération profil Discord : ${response.status} ${details}`);
		}

		const data = await response.json();
		return {
			provider: "discord",
			providerId: String(data.id),
			email: data.email || null,
			name: data.global_name || data.username || "Agent Discord",
		};
	}

	throw new Error(`Extraction de profil non implémentée pour : ${config.name}`);
}

module.exports = {
	PROVIDERS,
	getProviderConfig,
	getAuthUrl,
	exchangeCodeForTokens,
	decodeIdToken,
	getUserProfile,
};
