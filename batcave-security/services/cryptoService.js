const crypto = require("crypto");

// Génère une chaîne aléatoire sécurisée de 32 octets encodée en Base64URL
function generateCodeVerifier() {
	return crypto.randomBytes(32).toString("base64url");
}

// Crée le code_challenge à partir du code_verifier (SHA-256 + Base64URL)
function generateCodeChallenge(verifier) {
	return crypto.createHash("sha256").update(verifier).digest().toString("base64url");
}

module.exports = {
	generateCodeVerifier,
	generateCodeChallenge,
	generateState: generateCodeVerifier,
};
