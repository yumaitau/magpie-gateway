//! Credential-shaped strings in tool arguments and outputs.
//!
//! These are shape checks. A match is not proof that the value is a live secret.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecretKind {
	PrivateKey,
	AwsAccessKey,
	GitHubToken,
	SlackToken,
	BearerOrApiKey,
	Jwt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHit {
	pub kind: SecretKind,
	pub start: usize,
	pub end: usize,
}

pub fn scan(text: &str) -> Vec<SecretHit> {
	static PATTERNS: std::sync::OnceLock<Vec<(regex::Regex, SecretKind)>> =
		std::sync::OnceLock::new();
	let patterns = PATTERNS.get_or_init(|| {
		[
			(
				r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n[A-Za-z0-9+/=\r\n :,_-]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?",
				SecretKind::PrivateKey,
			),
			(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", SecretKind::AwsAccessKey),
			(
				r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
				SecretKind::GitHubToken,
			),
			(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", SecretKind::GitHubToken),
			(r"\bglpat-[A-Za-z0-9_-]{20,}\b", SecretKind::BearerOrApiKey),
			(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", SecretKind::SlackToken),
			(r"\bAIza[0-9A-Za-z_-]{35}\b", SecretKind::BearerOrApiKey),
			(
				r"(?i)\b(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{24,}",
				SecretKind::BearerOrApiKey,
			),
			(
				r"\bmp_(?:pool|scim)_[A-Za-z0-9_-]{20,}\b",
				SecretKind::BearerOrApiKey,
			),
			(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b", SecretKind::BearerOrApiKey),
			(
				r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b",
				SecretKind::BearerOrApiKey,
			),
			(
				r"\b[A-Za-z0-9][A-Za-z0-9_.-]{2}[78]Q~[A-Za-z0-9_~.-]{31,34}",
				SecretKind::BearerOrApiKey,
			),
			(
				r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}",
				SecretKind::BearerOrApiKey,
			),
			(
				r#"(?i)\b[A-Z0-9_-]*(?:api[_-]?key|token|secret(?:[_-]?key)?|access[_-]?key)\b['"]?\s*[:=]\s*['"]?[A-Za-z0-9_+-][A-Za-z0-9_.+/~=-]{15,}"#,
				SecretKind::BearerOrApiKey,
			),
			(
				r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
				SecretKind::Jwt,
			),
		]
		.into_iter()
		.map(|(pattern, kind)| (regex::Regex::new(pattern).expect("secret pattern"), kind))
		.collect()
	});
	let mut hits = Vec::new();
	for (expression, kind) in patterns {
		for found in expression.find_iter(text) {
			let start = found.start();
			let end = found.end();
			if !hits
				.iter()
				.any(|hit: &SecretHit| hit.kind == *kind && hit.start == start && hit.end == end)
			{
				hits.push(SecretHit {
					kind: *kind,
					start,
					end,
				});
			}
		}
	}
	hits.sort_by_key(|hit| (hit.start, hit.end));
	hits
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn finds_key_shapes_and_ignores_ordinary_words() {
		let text = "-----BEGIN PRIVATE KEY-----\nsecret\nAKIAIOSFODNN7EXAMPLE token=abcdefghijklmnopqrstuvwxyz eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.s3cr3ts3cr3ts3cr3t";
		let hits = scan(text);
		assert!(hits.iter().any(|hit| hit.kind == SecretKind::PrivateKey));
		assert!(hits.iter().any(|hit| hit.kind == SecretKind::AwsAccessKey));
		assert!(
			hits
				.iter()
				.any(|hit| hit.kind == SecretKind::BearerOrApiKey)
		);
		assert!(hits.iter().any(|hit| hit.kind == SecretKind::Jwt));
		assert!(scan("the secret of good tea").is_empty());
	}

	#[test]
	fn pem_private_key_covers_entire_block_and_matches_provider_keys() {
		let pem = "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0000000000000000000000\n-----END RSA PRIVATE KEY-----\nsuffix";
		let hits = scan(pem);
		assert_eq!(hits.len(), 1);
		assert_eq!(hits[0].kind, SecretKind::PrivateKey);
		let matched = &pem[hits[0].start..hits[0].end];
		assert!(matched.contains("MIIEpAIBAAKCAQEA"));
		assert!(matched.ends_with("-----END RSA PRIVATE KEY-----"));
		assert!(!matched.contains("suffix"));

		for sample in [
			"ASIAIOSFODNN7EXAMPLE",
			"gho_1234567890abcdefghijklmnop",
			"glpat-1234567890abcdefghij",
			"AIzaSyDummyKeyValueForTesting0123456789",
			"DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"SharedAccessKey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			"mp_pool_abcdefghijklmnopqrstuvwxyz012345",
			"mp_scim_abcdefghijklmnopqrstuvwxyz012345",
			"sk-ant-api03-1234567890abcdefghijklmnop",
			"sk-proj-1234567890abcdefghijklmnop",
			"Authorization: Bearer abcdefghijklmnopqrstuvwxyz1234",
		] {
			assert!(
				!scan(sample).is_empty(),
				"expected secret hit for: {sample}"
			);
		}

		let encrypted_pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
		let enc_hits = scan(encrypted_pem);
		assert_eq!(enc_hits.len(), 1);
		assert_eq!(
			&encrypted_pem[enc_hits[0].start..enc_hits[0].end],
			encrypted_pem
		);

		// Base64-padded Bearer tokens capture trailing '=' padding completely.
		let padded = "Authorization: Bearer Y2xpZW50OnNlY3JldF90b2tlbl92YWx1ZQ==";
		let padded_hits = scan(padded);
		assert_eq!(padded_hits.len(), 1);
		assert_eq!(
			&padded[padded_hits[0].start..padded_hits[0].end],
			"Bearer Y2xpZW50OnNlY3JldF90b2tlbl92YWx1ZQ=="
		);

		// Overlapping sk-ant- and sk- patterns produce a single deduplicated hit.
		let ant = "sk-ant-api03-1234567890abcdefghijklmnop";
		assert_eq!(scan(ant).len(), 1);

		// Prefixed env/JSON credential assignments and Entra client secrets are detected,
		// while file paths and ordinary prose are ignored.
		for sample in [
			"OPENAI_API_KEY=abcdef1234567890abcdef",
			"MAGPIE_OIDC_CLIENT_SECRET=abcdef1234567890abcdef",
			r#"{"client_secret": "abcdef1234567890abcdef"}"#,
			"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"Ab18Q~abcdefghijklmnopqrstuvwxyz0123456.",
		] {
			assert!(
				!scan(sample).is_empty(),
				"expected secret hit for: {sample}"
			);
		}
		for safe in [
			"secret: /etc/magpie/secrets/client.key",
			"api_key: ./config/dev-key.json",
			"token_endpoint: https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
			r#"{"secret": "tell nobody about this"}"#,
			"max_tokens: 12345678901234567890",
		] {
			assert!(scan(safe).is_empty(), "unexpected secret hit for: {safe}");
		}
	}
}
