// Banc d'essais automatisé officiel : TP5 - OAuth 2.0 & OIDC (Google, Microsoft, Discord)
// Autonome : démarre l'application sur le port 3457 et un mock OAuth2/OIDC sur le port 3458

process.env.NODE_ENV = "test";
process.env.PORT = "3457";

const MOCK_BASE = "http://127.0.0.1:3458";
const APP_BASE = "http://127.0.0.1:3457";

// Surcharge dynamique des endpoints OAuth2/OIDC avant le chargement du serveur
process.env.GOOGLE_AUTH_ENDPOINT = `${MOCK_BASE}/google/authorize`;
process.env.GOOGLE_TOKEN_ENDPOINT = `${MOCK_BASE}/google/token`;
process.env.GOOGLE_REDIRECT_URI = `${APP_BASE}/api/auth/callback/google`;
process.env.GOOGLE_CLIENT_ID = "mock_google_client_id";
process.env.GOOGLE_CLIENT_SECRET = "mock_google_client_secret";

process.env.MICROSOFT_AUTH_ENDPOINT = `${MOCK_BASE}/microsoft/authorize`;
process.env.MICROSOFT_TOKEN_ENDPOINT = `${MOCK_BASE}/microsoft/token`;
process.env.MICROSOFT_REDIRECT_URI = `${APP_BASE}/api/auth/callback/microsoft`;
process.env.MICROSOFT_CLIENT_ID = "mock_microsoft_client_id";
process.env.MICROSOFT_CLIENT_SECRET = "mock_microsoft_client_secret";

process.env.DISCORD_AUTH_ENDPOINT = `${MOCK_BASE}/discord/authorize`;
process.env.DISCORD_TOKEN_ENDPOINT = `${MOCK_BASE}/discord/token`;
process.env.DISCORD_USERINFO_ENDPOINT = `${MOCK_BASE}/discord/users/@me`;
process.env.DISCORD_REDIRECT_URI = `${APP_BASE}/api/auth/callback/discord`;
process.env.DISCORD_CLIENT_ID = "mock_discord_client_id";
process.env.DISCORD_CLIENT_SECRET = "mock_discord_client_secret";

const http = require("http");
const crypto = require("crypto");
const app = require("../batcave-security/server");
const db = require("../batcave-security/config/database");
const cryptoService = require("../batcave-security/services/cryptoService");

let appServer;
let mockServer;

// État partagé entre les tests et le serveur mock OAuth2/OIDC
const mockState = {
	codes: new Map(),
	discordTokens: new Map(),
};

function createFakeIdToken(payload) {
	const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
	const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
	return `${header}.${body}.fake_signature`;
}

function createMockOAuthServer() {
	return http.createServer((req, res) => {
		const url = new URL(req.url, MOCK_BASE);

		if (req.method === "POST" && url.pathname.endsWith("/token")) {
			let rawBody = "";
			req.on("data", (chunk) => {
				rawBody += chunk;
			});
			req.on("end", () => {
				const params = new URLSearchParams(rawBody);
				const code = params.get("code");
				const codeVerifier = params.get("code_verifier");
				const grantType = params.get("grant_type");
				const entry = mockState.codes.get(code);

				if (!entry || grantType !== "authorization_code") {
					res.writeHead(400, { "Content-Type": "application/json" });
					return res.end(JSON.stringify({ error: "invalid_grant" }));
				}

				// Validation PKCE S256 côté serveur d'autorisation mocké
				const computedChallenge = crypto
					.createHash("sha256")
					.update(codeVerifier || "")
					.digest()
					.toString("base64url");

				if (computedChallenge !== entry.codeChallenge) {
					res.writeHead(400, { "Content-Type": "application/json" });
					return res.end(JSON.stringify({ error: "invalid_pkce_verifier" }));
				}

				if (entry.provider === "google") {
					res.writeHead(200, { "Content-Type": "application/json" });
					return res.end(
						JSON.stringify({
							access_token: `google_access_${code}`,
							token_type: "Bearer",
							id_token: createFakeIdToken({
								sub: entry.profile.id,
								email: entry.profile.email,
								name: entry.profile.name,
							}),
						}),
					);
				}

				if (entry.provider === "microsoft") {
					res.writeHead(200, { "Content-Type": "application/json" });
					return res.end(
						JSON.stringify({
							access_token: `ms_access_${code}`,
							token_type: "Bearer",
							id_token: createFakeIdToken({
								sub: entry.profile.id,
								preferred_username: entry.profile.email,
								name: entry.profile.name,
							}),
						}),
					);
				}

				if (entry.provider === "discord") {
					const discordAccessToken = `discord_access_${code}`;
					mockState.discordTokens.set(discordAccessToken, entry.profile);
					// Discord est OAuth 2.0 pur : aucun id_token renvoyé
					res.writeHead(200, { "Content-Type": "application/json" });
					return res.end(
						JSON.stringify({
							access_token: discordAccessToken,
							token_type: "Bearer",
						}),
					);
				}

				res.writeHead(404, { "Content-Type": "application/json" });
				return res.end(JSON.stringify({ error: "unknown_provider" }));
			});
			return;
		}

		if (req.method === "GET" && url.pathname === "/discord/users/@me") {
			const auth = req.headers.authorization || "";
			const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
			const profile = token ? mockState.discordTokens.get(token) : null;

			if (!profile) {
				res.writeHead(401, { "Content-Type": "application/json" });
				return res.end(JSON.stringify({ message: "401: Unauthorized" }));
			}

			res.writeHead(200, { "Content-Type": "application/json" });
			return res.end(
				JSON.stringify({
					id: profile.id,
					username: profile.username || "discord_user",
					global_name: profile.name,
					email: profile.email,
				}),
			);
		}

		res.writeHead(404, { "Content-Type": "application/json" });
		res.end(JSON.stringify({ error: "not_found" }));
	});
}

function request(method, path, headers = {}) {
	return new Promise((resolve, reject) => {
		const url = new URL(path, APP_BASE);
		const req = http.request(
			{
				method,
				hostname: url.hostname,
				port: url.port,
				path: url.pathname + url.search,
				headers,
			},
			(res) => {
				let data = "";
				res.on("data", (chunk) => {
					data += chunk;
				});
				res.on("end", () => {
					let parsed = null;
					try {
						parsed = JSON.parse(data);
					} catch {
						parsed = data;
					}
					resolve({
						status: res.statusCode,
						headers: res.headers,
						body: parsed,
						raw: data,
					});
				});
			},
		);
		req.on("error", reject);
		req.end();
	});
}

function parseCookies(header) {
	if (!header) return {};
	const list = Array.isArray(header) ? header : [header];
	const cookies = {};
	for (const item of list) {
		const [pair, ...attrs] = item.split(";").map((part) => part.trim());
		const eqIdx = pair.indexOf("=");
		const name = pair.slice(0, eqIdx);
		const value = pair.slice(eqIdx + 1);
		cookies[name] = {
			value,
			raw: item,
			httpOnly: attrs.some((a) => a.toLowerCase() === "httponly"),
			sameSiteStrict: attrs.some((a) => a.toLowerCase() === "samesite=strict"),
		};
	}
	return cookies;
}

async function runTests() {
	console.log("===============================================================================");
	console.log("     BANC D'ESSAIS AUTOMATISÉ : TP5 - OAUTH 2.0 & OIDC (MULTIVERS BATCAVE)");
	console.log(
		"===============================================================================\n",
	);

	let passed = 0;
	let failed = 0;
	const sharedProviderId = `12345_${Date.now()}`;

	function assert(desc, condition, details = "") {
		if (condition) {
			console.log(`  [OK] ${desc}`);
			passed++;
		} else {
			console.error(`  [FAIL] ${desc}${details ? ` (${details})` : ""}`);
			failed++;
		}
	}

	mockServer = createMockOAuthServer();
	await new Promise((resolve) => mockServer.listen(3458, resolve));

	appServer = http.createServer(app);
	await new Promise((resolve) => appServer.listen(3457, resolve));

	try {
		// TEST 1 : Cryptographie PKCE (cryptoService)
		console.log("--- TEST 1 : Génération PKCE (code_verifier & code_challenge S256) ---");
		const verifier = cryptoService.generateCodeVerifier();
		const challenge = cryptoService.generateCodeChallenge(verifier);
		const expectedChallenge = crypto
			.createHash("sha256")
			.update(verifier)
			.digest()
			.toString("base64url");
		const state1 = cryptoService.generateState();
		const state2 = cryptoService.generateState();

		assert(
			"code_verifier encodé en Base64URL sans padding",
			/^[A-Za-z0-9_-]{43}$/.test(verifier),
		);
		assert("code_challenge === Base64URL(SHA-256(verifier))", challenge === expectedChallenge);
		assert("generateState génère des jetons aléatoires distincts", state1 !== state2);

		// TEST 2 : Présence des boutons OAuth 2.0 / OIDC dans login.html
		console.log("\n--- TEST 2 : Interface de connexion fédérée (/auth/login) ---");
		const loginPage = await request("GET", "/auth/login");
		assert("GET /auth/login renvoie 200 OK", loginPage.status === 200);
		assert(
			"En-tête Helmet Content-Security-Policy présent",
			!!loginPage.headers["content-security-policy"],
		);
		assert(
			"Bouton /api/auth/login/google présent dans login.html",
			loginPage.raw.includes("/api/auth/login/google"),
		);
		assert(
			"Bouton /api/auth/login/microsoft présent dans login.html",
			loginPage.raw.includes("/api/auth/login/microsoft"),
		);
		assert(
			"Bouton /api/auth/login/discord présent dans login.html",
			loginPage.raw.includes("/api/auth/login/discord"),
		);

		// TEST 3 : Redirections initiales 302 + PKCE + persistance oauth_sessions
		console.log("\n--- TEST 3 : Redirections OAuth 2.0 / OIDC et table oauth_sessions ---");
		const initSessions = {};
		for (const provider of ["google", "microsoft", "discord"]) {
			const res = await request("GET", `/api/auth/login/${provider}`);
			assert(`GET /api/auth/login/${provider} renvoie 302`, res.status === 302);
			const location = new URL(res.headers.location);
			const state = location.searchParams.get("state");
			const codeChallenge = location.searchParams.get("code_challenge");

			assert(
				`${provider} : response_type=code et code_challenge_method=S256`,
				location.searchParams.get("response_type") === "code" &&
					location.searchParams.get("code_challenge_method") === "S256",
			);
			assert(`${provider} : state et code_challenge présents`, !!state && !!codeChallenge);

			const dbSession = db.prepare("SELECT * FROM oauth_sessions WHERE state = ?").get(state);
			assert(
				`${provider} : session persistée dans oauth_sessions`,
				!!dbSession && dbSession.provider === provider,
			);
			assert(
				`${provider} : code_verifier en BDD correspond au code_challenge`,
				cryptoService.generateCodeChallenge(dbSession.code_verifier) === codeChallenge,
			);

			initSessions[provider] = { state, codeChallenge };
		}

		// TEST 4 : Refus / Annulation utilisateur (access_denied)
		console.log(
			"\n--- TEST 4 : Gestion propre du refus utilisateur (?error=access_denied) ---",
		);
		const cancelInit = await request("GET", "/api/auth/login/google");
		const cancelState = new URL(cancelInit.headers.location).searchParams.get("state");
		const cancelRes = await request(
			"GET",
			`/api/auth/callback/google?error=access_denied&state=${encodeURIComponent(cancelState)}`,
		);
		assert("Redirection propre 302 sans crash sur access_denied", cancelRes.status === 302);
		assert(
			"Redirection vers /auth/login?error=...",
			(cancelRes.headers.location || "").startsWith("/auth/login?error="),
		);
		const cleanedSession = db
			.prepare("SELECT * FROM oauth_sessions WHERE state = ?")
			.get(cancelState);
		assert("Session OAuth annulée purgée de oauth_sessions", !cleanedSession);

		// TEST 5 : Protection CSRF (state faux, mismatch provider, fournisseur inconnu)
		console.log("\n--- TEST 5 : Protection CSRF et contrôles de sécurité OAuth ---");
		const badStateRes = await request(
			"GET",
			"/api/auth/callback/google?code=abc&state=faux_state_inexistant",
		);
		assert("Callback avec faux state rejeté en 403 Forbidden", badStateRes.status === 403);

		const mismatchRes = await request(
			"GET",
			`/api/auth/callback/discord?code=abc&state=${encodeURIComponent(initSessions.google.state)}`,
		);
		assert(
			"Callback avec state d'un autre fournisseur rejeté en 403 Forbidden",
			mismatchRes.status === 403,
		);

		const unknownRes = await request("GET", "/api/auth/login/inconnu");
		assert("Fournisseur inconnu rejeté en 400 Bad Request", unknownRes.status === 400);

		// TEST 6 : Flux complet Google (OIDC id_token + anti-rejeu + cookies JWT + /api/me)
		console.log("\n--- TEST 6 : Flux complet Google (OIDC + PKCE + Cookies JWT) ---");
		const googleCode = `g_code_${Date.now()}`;
		mockState.codes.set(googleCode, {
			provider: "google",
			codeChallenge: initSessions.google.codeChallenge,
			profile: {
				id: sharedProviderId,
				email: "bruce.google@wayne.com",
				name: "Bruce Wayne Google",
			},
		});

		const googleCb = await request(
			"GET",
			`/api/auth/callback/google?code=${googleCode}&state=${encodeURIComponent(initSessions.google.state)}`,
		);
		assert("Callback Google réussi avec redirection 302", googleCb.status === 302);
		assert("Redirection vers /bat-computer", googleCb.headers.location === "/bat-computer");

		const googleCookies = parseCookies(googleCb.headers["set-cookie"]);
		assert(
			"Cookie token présent (HttpOnly + SameSite=Strict)",
			!!googleCookies.token &&
				googleCookies.token.httpOnly &&
				googleCookies.token.sameSiteStrict,
		);
		assert(
			"Cookie refreshToken présent (HttpOnly + SameSite=Strict)",
			!!googleCookies.refreshToken &&
				googleCookies.refreshToken.httpOnly &&
				googleCookies.refreshToken.sameSiteStrict,
		);

		const usedGoogleState = db
			.prepare("SELECT * FROM oauth_sessions WHERE state = ?")
			.get(initSessions.google.state);
		assert("State Google supprimé après usage unique", !usedGoogleState);

		const replayGoogleCb = await request(
			"GET",
			`/api/auth/callback/google?code=${googleCode}&state=${encodeURIComponent(initSessions.google.state)}`,
		);
		assert("Rejeu du même state Google bloqué en 403", replayGoogleCb.status === 403);

		const meRes = await request("GET", "/api/me", {
			Cookie: `token=${googleCookies.token.value}`,
		});
		assert("Accès à /api/me autorisé avec le JWT fédéré (200 OK)", meRes.status === 200);
		assert(
			"Profil /api/me cohérent avec le compte Google",
			meRes.body?.username === `google_${sharedProviderId}`,
		);

		// TEST 7 : Flux complet Microsoft (OIDC avec preferred_username + même ID)
		console.log("\n--- TEST 7 : Flux complet Microsoft (OIDC preferred_username) ---");
		const msCode = `ms_code_${Date.now()}`;
		mockState.codes.set(msCode, {
			provider: "microsoft",
			codeChallenge: initSessions.microsoft.codeChallenge,
			profile: {
				id: sharedProviderId,
				email: "bruce.ms@wayne-ent.onmicrosoft.com",
				name: "Bruce Wayne Microsoft",
			},
		});

		const msCb = await request(
			"GET",
			`/api/auth/callback/microsoft?code=${msCode}&state=${encodeURIComponent(initSessions.microsoft.state)}`,
		);
		assert(
			"Callback Microsoft réussi (302 -> /bat-computer)",
			msCb.status === 302 && msCb.headers.location === "/bat-computer",
		);
		const msUser = db
			.prepare("SELECT * FROM users WHERE provider = 'microsoft' AND provider_id = ?")
			.get(sharedProviderId);
		assert(
			"Compte Microsoft créé avec email extrait depuis preferred_username",
			!!msUser && msUser.email === "bruce.ms@wayne-ent.onmicrosoft.com",
		);

		// TEST 8 : Flux complet Discord (OAuth 2.0 pur via /api/users/@me, sans id_token)
		console.log("\n--- TEST 8 : Flux complet Discord (OAuth 2.0 pur /api/users/@me) ---");
		const discordCode = `dc_code_${Date.now()}`;
		mockState.codes.set(discordCode, {
			provider: "discord",
			codeChallenge: initSessions.discord.codeChallenge,
			profile: {
				id: sharedProviderId,
				username: "dark_knight",
				email: "bruce.discord@gotham.gg",
				name: "Dark Knight Discord",
			},
		});

		const discordCb = await request(
			"GET",
			`/api/auth/callback/discord?code=${discordCode}&state=${encodeURIComponent(initSessions.discord.state)}`,
		);
		assert(
			"Callback Discord réussi sans id_token (302 -> /bat-computer)",
			discordCb.status === 302 && discordCb.headers.location === "/bat-computer",
		);
		const discordUser = db
			.prepare("SELECT * FROM users WHERE provider = 'discord' AND provider_id = ?")
			.get(sharedProviderId);
		assert(
			"Compte Discord créé avec profil issu de /api/users/@me",
			!!discordUser &&
				discordUser.email === "bruce.discord@gotham.gg" &&
				discordUser.name === "Dark Knight Discord",
		);

		// TEST 9 : Anti-collision multi-fournisseurs & Upsert ON CONFLICT
		console.log("\n--- TEST 9 : Anti-collision multi-fournisseurs & Upsert idempotent ---");
		const allWithSameId = db
			.prepare(
				"SELECT id, provider, provider_id, email, name FROM users WHERE provider_id = ?",
			)
			.all(sharedProviderId);
		assert(
			"Un même provider_id chez Google, Microsoft et Discord crée 3 comptes distincts",
			allWithSameId.length === 3,
			`trouvé ${allWithSameId.length}`,
		);

		const googleBefore = allWithSameId.find((u) => u.provider === "google");

		// Seconde connexion Google avec email/name modifiés -> mise à jour sans doublon
		const googleInit2 = await request("GET", "/api/auth/login/google");
		const googleLoc2 = new URL(googleInit2.headers.location);
		const googleState2 = googleLoc2.searchParams.get("state");
		const googleChallenge2 = googleLoc2.searchParams.get("code_challenge");
		const googleCode2 = `g_code2_${Date.now()}`;
		mockState.codes.set(googleCode2, {
			provider: "google",
			codeChallenge: googleChallenge2,
			profile: {
				id: sharedProviderId,
				email: "bruce.updated@wayne.com",
				name: "Batman Mis À Jour",
			},
		});

		const googleCb2 = await request(
			"GET",
			`/api/auth/callback/google?code=${googleCode2}&state=${encodeURIComponent(googleState2)}`,
		);
		assert("Reconnexion Google (upsert) réussie (302)", googleCb2.status === 302);

		const googleAfter = db
			.prepare("SELECT * FROM users WHERE provider = 'google' AND provider_id = ?")
			.get(sharedProviderId);
		const totalAfter = db
			.prepare("SELECT COUNT(*) as count FROM users WHERE provider_id = ?")
			.get(sharedProviderId).count;

		assert("Aucun doublon créé lors de la reconnexion (toujours 3 comptes)", totalAfter === 3);
		assert("ID utilisateur conservé lors de l'upsert", googleAfter.id === googleBefore.id);
		assert(
			"Champs email et name mis à jour via ON CONFLICT",
			googleAfter.email === "bruce.updated@wayne.com" &&
				googleAfter.name === "Batman Mis À Jour",
		);
	} catch (err) {
		console.error("\nErreur critique lors de l'exécution du banc d'essais TP5 :", err);
		failed++;
	} finally {
		// Nettoyage des comptes de test créés pour laisser SQLite propre
		try {
			db.prepare("DELETE FROM users WHERE provider_id = ?").run(sharedProviderId);
		} catch {
			// Ignorer en cas de nettoyage
		}
		if (appServer) {
			appServer.close();
		}
		if (mockServer) {
			mockServer.close();
		}
	}

	console.log(
		"\n===============================================================================",
	);
	console.log(
		`RÉSULTATS : ${passed} validé(s), ${failed} échoué(s) sur ${passed + failed} tests.`,
	);
	console.log("===============================================================================");

	process.exit(failed > 0 ? 1 : 0);
}

runTests();
