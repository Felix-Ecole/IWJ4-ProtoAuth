// Contrôleur d'authentification fédérée OAuth 2.0 / OIDC (Authorization Code + PKCE)
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const db = require("../config/database");
const cryptoService = require("../services/cryptoService");
const oauthService = require("../services/oauthService");
const userModel = require("../models/userModel");
const { JWT_SECRET, getUserScopes, auditLog } = require("../routes/auth/helpers");

// GET /login/:provider - Prépare PKCE + state et redirige vers le fournisseur
function redirectToProvider(req, res) {
	const provider = String(req.params.provider || "")
		.toLowerCase()
		.trim();
	const config = oauthService.getProviderConfig(provider);

	if (!config) {
		return res.status(400).json({
			error: `Fournisseur OAuth non supporté : '${provider}'.`,
			code: "UNSUPPORTED_PROVIDER",
		});
	}

	if (!config.clientId || config.clientId === "a_completer") {
		return res.redirect(
			"/auth/login?error=" +
				encodeURIComponent(
					`Fournisseur ${provider} non configuré dans .env (CLIENT_ID manquant).`,
				),
		);
	}

	const state = cryptoService.generateState();
	const codeVerifier = cryptoService.generateCodeVerifier();
	const codeChallenge = cryptoService.generateCodeChallenge(codeVerifier);

	userModel.saveOAuthSession(state, provider, codeVerifier);

	const authUrl = oauthService.getAuthUrl(provider, state, codeChallenge);
	return res.redirect(authUrl);
}

// GET /callback/:provider - Gère le retour du fournisseur, vérifie state/PKCE et ouvre la session JWT
async function handleProviderCallback(req, res) {
	const provider = String(req.params.provider || "")
		.toLowerCase()
		.trim();
	const config = oauthService.getProviderConfig(provider);

	if (!config) {
		return res.status(400).json({
			error: `Fournisseur OAuth non supporté : '${provider}'.`,
			code: "UNSUPPORTED_PROVIDER",
		});
	}

	const { code, state, error, error_description: errorDescription } = req.query;

	// Priorité 1 : Refus ou annulation par l'utilisateur chez le fournisseur (Étape 3 TP5)
	if (error) {
		if (state) {
			try {
				userModel.deleteOAuthSession(String(state));
			} catch {
				// Session déjà absente
			}
		}
		auditLog("anonyme", "OAUTH_CANCELLED", req);
		const reason = errorDescription
			? `Authentification ${provider} annulée : ${errorDescription}`
			: `Authentification ${provider} annulée ou refusée (${error}).`;
		return res.redirect("/auth/login?error=" + encodeURIComponent(reason));
	}

	// Priorité 2 : Contrôle de présence et d'authenticité du state CSRF
	if (!code || !state) {
		return res.status(400).json({
			error: "Paramètres OAuth requis manquants (code ou state).",
			code: "MISSING_OAUTH_PARAMS",
		});
	}

	const session = userModel.getOAuthSession(String(state));
	if (!session || session.provider !== provider) {
		auditLog("anonyme", "OAUTH_INVALID_STATE", req);
		return res.status(403).json({
			error: "Invalid state token. Access Denied.",
			code: "INVALID_STATE",
		});
	}

	// Priorité 3 : Suppression immédiate du state (usage unique anti-rejeu)
	userModel.deleteOAuthSession(String(state));

	// Priorité 4 : Échange du code, récupération profil, upsert SQLite et émission des cookies JWT
	try {
		const tokens = await oauthService.exchangeCodeForTokens(
			provider,
			String(code),
			session.code_verifier,
		);
		const userProfile = await oauthService.getUserProfile(provider, tokens);
		const user = userModel.upsertUser(userProfile);

		const userScopes = getUserScopes(user.username, user.role);

		const accessToken = jwt.sign(
			{
				id: user.id,
				username: user.username,
				role: user.role,
				provider: user.provider,
				email: user.email,
				scopes: userScopes,
				is2FAVerified: true,
			},
			JWT_SECRET,
			{ expiresIn: "15m" },
		);

		const refreshToken = crypto.randomBytes(64).toString("hex");
		const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();

		db.prepare(
			"INSERT INTO refresh_tokens (user_id, token, expires_at, is_used) VALUES (?, ?, ?, 0)",
		).run(user.id, refreshToken, expiresAt);

		res.cookie("token", accessToken, {
			httpOnly: true,
			sameSite: "strict",
			maxAge: 15 * 60 * 1000,
			secure: false,
		});

		res.cookie("refreshToken", refreshToken, {
			httpOnly: true,
			sameSite: "strict",
			maxAge: 7 * 24 * 60 * 60 * 1000,
			secure: false,
		});

		auditLog(user.username, `OAUTH_LOGIN_${provider.toUpperCase()}`, req);

		return res.redirect("/bat-computer");
	} catch (err) {
		console.error(`Erreur callback OAuth (${provider}) :`, err);
		auditLog("anonyme", `OAUTH_ERROR_${provider.toUpperCase()}`, req);
		return res.redirect(
			"/auth/login?error=" +
				encodeURIComponent(
					`Échec de l'authentification via ${provider}. Veuillez réessayer.`,
				),
		);
	}
}

module.exports = {
	redirectToProvider,
	handleProviderCallback,
};
