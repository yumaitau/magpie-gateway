//! DLP actions over recogniser hits.
//!
//! Tokenise stores an HMAC prefix, not a reversible token. Redact and mask
//! drop the matched characters. Hits returned to the UI never include the
//! raw match.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::au::{self, AuHit, IdentifierKind};
use crate::presidio::PresidioEntity;
use crate::pspf::{self, Marking};
use crate::secrets::{self, SecretHit, SecretKind};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
	Allow,
	Log,
	Redact,
	Mask,
	Tokenise,
	Block,
	RequireApproval,
}

impl Action {
	pub fn rank(self) -> u8 {
		match self {
			Self::Allow => 0,
			Self::Log => 1,
			Self::Redact => 2,
			Self::Mask => 3,
			Self::Tokenise => 4,
			Self::RequireApproval => 5,
			Self::Block => 6,
		}
	}

	pub fn as_str(self) -> &'static str {
		match self {
			Self::Allow => "allow",
			Self::Log => "log",
			Self::Redact => "redact",
			Self::Mask => "mask",
			Self::Tokenise => "tokenise",
			Self::RequireApproval => "require approval",
			Self::Block => "block",
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HitKind {
	Abn,
	Acn,
	Tfn,
	Medicare,
	Ihi,
	Dva,
	Email,
	PaymentCard,
	Crn,
	Passport,
	PassportMrz,
	DriverLicence,
	Bsb,
	AccountNumber,
	Phone,
	Address,
	Marking,
	Caveat,
	Secret,
	Presidio,
}

impl From<IdentifierKind> for HitKind {
	fn from(kind: IdentifierKind) -> Self {
		match kind {
			IdentifierKind::Abn => Self::Abn,
			IdentifierKind::Acn => Self::Acn,
			IdentifierKind::Tfn => Self::Tfn,
			IdentifierKind::Medicare => Self::Medicare,
			IdentifierKind::Ihi => Self::Ihi,
			IdentifierKind::Dva => Self::Dva,
			IdentifierKind::Email => Self::Email,
			IdentifierKind::PaymentCard => Self::PaymentCard,
			IdentifierKind::Crn => Self::Crn,
			IdentifierKind::Passport => Self::Passport,
			IdentifierKind::PassportMrz => Self::PassportMrz,
			IdentifierKind::DriverLicence => Self::DriverLicence,
			IdentifierKind::Bsb => Self::Bsb,
			IdentifierKind::AccountNumber => Self::AccountNumber,
			IdentifierKind::Phone => Self::Phone,
			IdentifierKind::Address => Self::Address,
		}
	}
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DlpRule {
	pub id: String,
	pub kind: HitKind,
	pub action: Action,
	#[serde(default = "enabled_by_default")]
	pub enabled: bool,
	#[serde(default)]
	pub exceptions: Vec<DlpException>,
}

/// Exact matches are stored as keyed fingerprints, never original values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DlpException {
	pub id: String,
	pub label: String,
	pub fingerprint: String,
}

pub fn exception_fingerprint(kind: HitKind, value: &str, key: &[u8]) -> Option<String> {
	if key.is_empty() || value.is_empty() || matches!(kind, HitKind::Marking | HitKind::Caveat) {
		return None;
	}
	let mut mac = HmacSha256::new_from_slice(key).ok()?;
	mac.update(b"magpie-dlp-exception-v1\0");
	mac.update(kind_name(kind).as_bytes());
	mac.update(b"\0");
	mac.update(value.as_bytes());
	Some(hex8(&mac.finalize().into_bytes()))
}

fn enabled_by_default() -> bool {
	true
}

pub fn detector_enabled(rules: &[DlpRule], kind: HitKind) -> bool {
	rules
		.iter()
		.find(|rule| rule.kind == kind)
		.is_none_or(|rule| rule.enabled)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicHit {
	pub kind: HitKind,
	pub action: Action,
	pub start: usize,
	pub end: usize,
	pub preview: String,
	pub note: String,
}

#[derive(Debug, Clone)]
struct Span {
	start: usize,
	end: usize,
	kind: HitKind,
	action: Action,
	note: String,
	replacement: String,
}

#[derive(Debug, Clone)]
pub struct DlpOutcome {
	pub action: Action,
	pub output: String,
	pub hits: Vec<PublicHit>,
	pub highest_marking: Option<Marking>,
}

pub fn default_rules() -> Vec<DlpRule> {
	let kinds = [
		HitKind::Abn,
		HitKind::Acn,
		HitKind::Tfn,
		HitKind::Medicare,
		HitKind::Ihi,
		HitKind::Dva,
		HitKind::Email,
		HitKind::PaymentCard,
		HitKind::Crn,
		HitKind::Passport,
		HitKind::PassportMrz,
		HitKind::DriverLicence,
		HitKind::Bsb,
		HitKind::AccountNumber,
		HitKind::Phone,
		HitKind::Address,
		HitKind::Secret,
		HitKind::Presidio,
	];
	kinds
		.into_iter()
		.map(|kind| DlpRule {
			id: format!("default-{}", kind_name(kind)),
			kind,
			action: Action::Redact,
			enabled: true,
			exceptions: Vec::new(),
		})
		.chain([
			DlpRule {
				id: "default-marking".to_string(),
				kind: HitKind::Marking,
				action: Action::Log,
				enabled: true,
				exceptions: Vec::new(),
			},
			DlpRule {
				id: "default-caveat".to_string(),
				kind: HitKind::Caveat,
				action: Action::Log,
				enabled: true,
				exceptions: Vec::new(),
			},
		])
		.collect()
}

pub fn kind_name(kind: HitKind) -> &'static str {
	match kind {
		HitKind::Abn => "abn",
		HitKind::Acn => "acn",
		HitKind::Tfn => "tfn",
		HitKind::Medicare => "medicare",
		HitKind::Ihi => "ihi",
		HitKind::Dva => "dva",
		HitKind::Email => "email",
		HitKind::PaymentCard => "payment-card",
		HitKind::Crn => "crn",
		HitKind::Passport => "passport",
		HitKind::PassportMrz => "passport-mrz",
		HitKind::DriverLicence => "driver-licence",
		HitKind::Bsb => "bsb",
		HitKind::AccountNumber => "account-number",
		HitKind::Phone => "phone",
		HitKind::Address => "address",
		HitKind::Marking => "marking",
		HitKind::Caveat => "caveat",
		HitKind::Secret => "secret",
		HitKind::Presidio => "presidio",
	}
}

fn action_for(rules: &[DlpRule], kind: HitKind) -> Action {
	rules
		.iter()
		.find(|rule| rule.kind == kind)
		.map(|rule| rule.action)
		.unwrap_or(Action::Log)
}

pub fn inspect(
	text: &str,
	metadata: &std::collections::BTreeMap<String, String>,
	rules: &[DlpRule],
	presidio: &[PresidioEntity],
	token_key: &[u8],
) -> DlpOutcome {
	let rules = if rules.is_empty() {
		default_rules()
	} else {
		rules.to_vec()
	};
	let mut spans = Vec::new();
	for hit in au::scan(text) {
		push_au(
			&mut spans,
			text,
			&hit,
			action_for(&rules, HitKind::from(hit.kind)),
			token_key,
		);
	}
	for hit in secrets::scan(text) {
		push_secret(
			&mut spans,
			text,
			&hit,
			action_for(&rules, HitKind::Secret),
			token_key,
		);
	}
	let text_markings = pspf::scan_text(text);
	let meta_markings = pspf::scan_metadata(metadata);
	let highest = text_markings.highest().max(meta_markings.highest());
	for hit in text_markings.markings {
		let action = action_for(&rules, HitKind::Marking);
		spans.push(span_from_slice(
			text,
			hit.start,
			hit.end,
			HitKind::Marking,
			action,
			hit.marking.as_str(),
			token_key,
		));
	}
	for hit in meta_markings.markings {
		let note = hit.marking.as_str();
		if spans
			.iter()
			.any(|span| span.kind == HitKind::Marking && span.note == note)
		{
			continue;
		}
		let action = action_for(&rules, HitKind::Marking);
		let replacement = if matches!(action, Action::Allow | Action::Log) {
			String::new()
		} else {
			"[redacted]".to_string()
		};
		spans.push(Span {
			start: 0,
			end: 0,
			kind: HitKind::Marking,
			action,
			note: note.to_string(),
			replacement,
		});
	}
	for (caveat, start, end) in pspf::scan_caveat_spans(text) {
		spans.push(span_from_slice(
			text,
			start,
			end,
			HitKind::Caveat,
			action_for(&rules, HitKind::Caveat),
			caveat.as_str(),
			token_key,
		));
	}
	for caveat in meta_markings.caveats {
		let note = caveat.as_str();
		if spans
			.iter()
			.any(|span| span.kind == HitKind::Caveat && span.note == note)
		{
			continue;
		}
		let action = action_for(&rules, HitKind::Caveat);
		let replacement = if matches!(action, Action::Allow | Action::Log) {
			String::new()
		} else {
			"[redacted]".to_string()
		};
		spans.push(Span {
			start: 0,
			end: 0,
			kind: HitKind::Caveat,
			action,
			note: note.to_string(),
			replacement,
		});
	}
	if !presidio.is_empty() {
		let char_bytes: Vec<usize> = text
			.char_indices()
			.map(|(byte_index, _)| byte_index)
			.collect();
		let action = action_for(&rules, HitKind::Presidio);
		for entity in presidio {
			if entity.start >= entity.end {
				continue;
			}
			// Presidio reports Unicode codepoint offsets; convert to UTF-8 byte offsets.
			let start = char_bytes.get(entity.start).copied().unwrap_or(text.len());
			let end = char_bytes.get(entity.end).copied().unwrap_or(text.len());
			if start >= end {
				continue;
			}
			spans.push(span_from_slice(
				text,
				start,
				end,
				HitKind::Presidio,
				action,
				&format!("presidio:{}", entity.entity_type),
				token_key,
			));
		}
	}
	// Keep every finding for policy precedence and evidence. A broad allow
	// match must never hide a narrower block/redact match over the same text.
	let chosen: Vec<_> = spans
		.into_iter()
		.filter(|span| detector_enabled(&rules, span.kind))
		.filter(|span| {
			let Some(rule) = rules.iter().find(|rule| rule.kind == span.kind) else {
				return true;
			};
			if rule.exceptions.is_empty() {
				return true;
			}
			let Some(value) = text.get(span.start..span.end) else {
				return true;
			};
			let Some(fingerprint) = exception_fingerprint(span.kind, value, token_key) else {
				return true;
			};
			!rule
				.exceptions
				.iter()
				.any(|exception| exception.fingerprint == fingerprint)
		})
		.collect();
	let action = chosen
		.iter()
		.map(|span| span.action)
		.max_by_key(|action| action.rank())
		.unwrap_or(Action::Allow);
	let output = if matches!(action, Action::Block | Action::RequireApproval) {
		String::new()
	} else {
		apply_replacements(text, &chosen)
	};
	let hits = chosen
		.iter()
		.map(|span| PublicHit {
			kind: span.kind,
			action: span.action,
			start: span.start,
			end: span.end,
			preview: preview(&span.replacement, span.action),
			note: span.note.clone(),
		})
		.collect();
	DlpOutcome {
		action,
		output,
		hits,
		highest_marking: highest,
	}
}

fn preview(replacement: &str, action: Action) -> String {
	match action {
		Action::Allow | Action::Log => "[logged, text withheld]".to_string(),
		_ => replacement.to_string(),
	}
}

fn push_au(spans: &mut Vec<Span>, text: &str, hit: &AuHit, action: Action, token_key: &[u8]) {
	spans.push(span_from_slice(
		text,
		hit.start,
		hit.end,
		HitKind::from(hit.kind),
		action,
		hit.note,
		token_key,
	));
}

fn push_secret(
	spans: &mut Vec<Span>,
	text: &str,
	hit: &SecretHit,
	action: Action,
	token_key: &[u8],
) {
	let note = match hit.kind {
		SecretKind::PrivateKey => "private key",
		SecretKind::AwsAccessKey => "cloud access key shape",
		SecretKind::GitHubToken => "source host token shape",
		SecretKind::SlackToken => "chat token shape",
		SecretKind::BearerOrApiKey => "api key assignment",
		SecretKind::Jwt => "jwt shape",
	};
	spans.push(span_from_slice(
		text,
		hit.start,
		hit.end,
		HitKind::Secret,
		action,
		note,
		token_key,
	));
}

fn span_from_slice(
	text: &str,
	start: usize,
	end: usize,
	kind: HitKind,
	action: Action,
	note: &str,
	token_key: &[u8],
) -> Span {
	let matched = text.get(start..end).unwrap_or("");
	let replacement = match action {
		Action::Redact | Action::Block | Action::RequireApproval => "[redacted]".to_string(),
		Action::Mask => mask(matched),
		Action::Tokenise => tokenise(kind, matched, token_key),
		Action::Allow | Action::Log => String::new(),
	};
	Span {
		start,
		end,
		kind,
		action,
		note: note.to_string(),
		replacement,
	}
}

fn mask(value: &str) -> String {
	let chars: Vec<char> = value.chars().collect();
	if chars.len() <= 2 {
		return "*".repeat(chars.len());
	}
	let mut out = "*".repeat(chars.len() - 2);
	out.push(chars[chars.len() - 2]);
	out.push(chars[chars.len() - 1]);
	out
}

fn tokenise(kind: HitKind, value: &str, key: &[u8]) -> String {
	// An empty key used to fall back to a well-known HMAC key. That made
	// every token guessable. Redact instead of minting one.
	if key.is_empty() {
		return "[redacted]".to_string();
	}
	let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
	mac.update(kind_name(kind).as_bytes());
	mac.update(b":");
	mac.update(value.as_bytes());
	let bytes = mac.finalize().into_bytes();
	format!(
		"TOK_{}_{}",
		kind_name(kind).to_ascii_uppercase(),
		hex8(&bytes[..16])
	)
}

fn hex8(bytes: &[u8]) -> String {
	const HEX: &[u8; 16] = b"0123456789abcdef";
	let mut out = String::new();
	for byte in bytes {
		out.push(HEX[(byte >> 4) as usize] as char);
		out.push(HEX[(byte & 0x0f) as usize] as char);
	}
	out
}

fn apply_replacements(text: &str, spans: &[Span]) -> String {
	let mut ordered: Vec<Span> = spans
		.iter()
		.filter(|s| {
			s.end > s.start
				&& !s.replacement.is_empty()
				&& text.is_char_boundary(s.start)
				&& text.is_char_boundary(s.end)
		})
		.cloned()
		.collect();
	ordered.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
	let mut merged: Vec<Span> = Vec::new();
	for span in ordered {
		if let Some(last) = merged.last_mut()
			&& span.start < last.end
		{
			last.end = last.end.max(span.end);
			// Overlapping transformations cannot safely preserve either partial
			// reveal or pseudonym, so redact the entire union.
			last.replacement = "[redacted]".into();
		} else {
			merged.push(span);
		}
	}
	let mut out = String::new();
	let mut cursor = 0;
	for span in merged {
		out.push_str(&text[cursor..span.start]);
		out.push_str(&span.replacement);
		cursor = span.end;
	}
	out.push_str(&text[cursor..]);
	out
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn exact_exceptions_are_detector_specific_case_sensitive_and_fail_closed_on_key_change() {
		let mut rules = default_rules();
		let fingerprint =
			exception_fingerprint(HitKind::Email, "fixture@example.com", b"private-key").unwrap();
		assert!(!fingerprint.contains("fixture"));
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Email)
			.unwrap()
			.exceptions
			.push(DlpException {
				id: "one".into(),
				label: "Test fixture".into(),
				fingerprint,
			});
		let text = "fixture@example.com and real@example.com";
		let outcome = inspect(text, &Default::default(), &rules, &[], b"private-key");
		assert!(outcome.output.contains("fixture@example.com"));
		assert!(!outcome.output.contains("real@example.com"));
		assert_eq!(
			outcome
				.hits
				.iter()
				.filter(|h| h.kind == HitKind::Email)
				.count(),
			1
		);
		assert_eq!(
			inspect(
				"Fixture@example.com",
				&Default::default(),
				&rules,
				&[],
				b"private-key"
			)
			.action,
			Action::Redact
		);
		assert_eq!(
			inspect(
				"fixture@example.com",
				&Default::default(),
				&rules,
				&[],
				b"rotated-key"
			)
			.action,
			Action::Redact
		);
		assert_ne!(
			exception_fingerprint(HitKind::Secret, "fixture@example.com", b"private-key"),
			exception_fingerprint(HitKind::Email, "fixture@example.com", b"private-key")
		);
		assert!(exception_fingerprint(HitKind::Marking, "SECRET", b"private-key").is_none());
		assert!(exception_fingerprint(HitKind::Email, "fixture@example.com", b"").is_none());
	}

	#[test]
	fn old_rules_remain_enabled_and_disabled_rules_produce_no_findings() {
		let legacy: DlpRule = serde_json::from_value(
			serde_json::json!({"id":"default-email","kind":"email","action":"redact"}),
		)
		.unwrap();
		assert!(legacy.enabled);
		let text = "Contact jane@example.com";
		let mut rules = default_rules();
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Email)
			.unwrap()
			.enabled = false;
		let outcome = inspect(text, &Default::default(), &rules, &[], b"key");
		assert_eq!(outcome.output, text);
		assert!(outcome.hits.is_empty());
		assert_eq!(outcome.action, Action::Allow);
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Email)
			.unwrap()
			.enabled = true;
		assert!(
			!inspect(text, &Default::default(), &rules, &[], b"key")
				.output
				.contains("jane@example.com")
		);
	}

	#[test]
	fn disabling_marking_findings_keeps_classification_routing() {
		let mut rules = default_rules();
		for rule in &mut rules {
			rule.enabled = false;
		}
		let outcome = inspect("SECRET", &Default::default(), &rules, &[], b"key");
		assert!(outcome.hits.is_empty());
		assert_eq!(outcome.highest_marking, Some(Marking::Secret));
		assert!(
			!crate::sovereignty::check_route(
				outcome.highest_marking,
				"au",
				"approved",
				&["approved".into()],
				false
			)
			.allowed
		);
	}

	#[test]
	fn redacts_abn_and_keeps_the_raw_value_out_of_the_hit() {
		let text = "Please file ABN 12 000 000 041 today.";
		let outcome = inspect(
			text,
			&Default::default(),
			&default_rules(),
			&[],
			b"test-key",
		);
		assert!(outcome.output.contains("[redacted]"));
		assert!(!outcome.output.contains("12 000 000 041"));
		assert!(outcome.hits.iter().any(|hit| hit.kind == HitKind::Abn));
		let encoded = serde_json::to_string(&outcome.hits).unwrap();
		assert!(!encoded.contains("12000000041"));
		assert!(!encoded.contains("12 000 000 041"));
	}

	#[test]
	fn tokenise_is_stable_and_not_the_original() {
		let mut rules = default_rules();
		for rule in &mut rules {
			if rule.kind == HitKind::Acn {
				rule.action = Action::Tokenise;
			}
		}
		let text = "ACN 123 456 780";
		let first = inspect(text, &Default::default(), &rules, &[], b"test-key");
		let second = inspect(text, &Default::default(), &rules, &[], b"test-key");
		assert_eq!(first.output, second.output);
		assert!(first.output.contains("TOK_ACN_"));
		assert!(!first.output.contains("123"));
	}

	#[test]
	fn empty_token_key_does_not_use_a_well_known_key() {
		let mut rules = default_rules();
		for rule in &mut rules {
			if rule.kind == HitKind::Acn {
				rule.action = Action::Tokenise;
			}
		}
		let text = "ACN 123 456 780";
		let empty = inspect(text, &Default::default(), &rules, &[], b"");
		let example = inspect(
			text,
			&Default::default(),
			&rules,
			&[],
			b"magpie-example-key",
		);
		assert!(!empty.output.contains("TOK_"), "{}", empty.output);
		assert!(empty.output.contains("[redacted]"));
		assert!(example.output.contains("TOK_ACN_"));
		assert_ne!(empty.output, example.output);
	}

	#[test]
	fn block_wins_over_redact() {
		let mut rules = default_rules();
		for rule in &mut rules {
			if rule.kind == HitKind::Secret {
				rule.action = Action::Block;
			}
		}
		let text = "ABN 12 000 000 041 AKIAIOSFODNN7EXAMPLE";
		let outcome = inspect(text, &Default::default(), &rules, &[], b"k");
		assert_eq!(outcome.action, Action::Block);
		assert!(outcome.output.is_empty());
	}
}

#[cfg(test)]
mod overlap_privacy_tests {
	use super::*;
	#[test]
	fn overlapping_allow_never_hides_a_block() {
		let mut rules = default_rules();
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Acn)
			.unwrap()
			.action = Action::Allow;
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Tfn)
			.unwrap()
			.action = Action::Block;
		let result = inspect(
			"ACN / TFN 123 456 780",
			&Default::default(),
			&rules,
			&[],
			b"test-key",
		);
		assert_eq!(result.action, Action::Block);
		assert!(result.output.is_empty());
		assert!(result.hits.iter().any(|h| h.kind == HitKind::Tfn));
		assert!(
			!serde_json::to_string(&result.hits)
				.unwrap()
				.contains("123 456 780")
		);
	}
	#[test]
	fn overlapping_redactions_cover_the_entire_span() {
		let spans = vec![
			span_from_slice("abcdefghij", 0, 5, HitKind::Tfn, Action::Redact, "", b"k"),
			span_from_slice(
				"abcdefghij",
				3,
				10,
				HitKind::Medicare,
				Action::Redact,
				"",
				b"k",
			),
		];
		assert_eq!(apply_replacements("abcdefghij", &spans), "[redacted]");
	}

	#[test]
	fn presidio_unicode_character_offsets_redact_exact_span() {
		let text = "Café — Jordan Smith visited";
		// Character indices of "Jordan Smith" in `text`:
		// "Café — " is 7 Unicode scalar values (10 UTF-8 bytes).
		let start_chars = "Café — ".chars().count();
		let end_chars = start_chars + "Jordan Smith".chars().count();
		let entity = PresidioEntity {
			entity_type: "PERSON".into(),
			start: start_chars,
			end: end_chars,
			score: 0.9,
		};
		let outcome = inspect(text, &Default::default(), &default_rules(), &[entity], b"k");
		assert_eq!(outcome.action, Action::Redact);
		assert_eq!(outcome.output, "Café — [redacted] visited");
		assert!(!outcome.output.contains("Jordan"));
	}

	#[test]
	fn mask_action_preserves_only_final_two_characters() {
		let mut rules = default_rules();
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Abn)
			.unwrap()
			.action = Action::Mask;
		let outcome = inspect("ABN 12 000 000 041", &Default::default(), &rules, &[], b"k");
		assert_eq!(outcome.action, Action::Mask);
		assert!(
			outcome.output.contains("************41"),
			"{}",
			outcome.output
		);
		assert!(!outcome.output.contains("12 000"));
	}

	#[test]
	fn pem_private_key_redaction_strips_key_material_from_output() {
		let text = "key:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\ndone";
		let outcome = inspect(text, &Default::default(), &default_rules(), &[], b"k");
		assert_eq!(outcome.action, Action::Redact);
		assert!(!outcome.output.contains("MIIEvQIBADANBgkqhkiG9w0"));
		assert!(outcome.output.contains("done"));
	}

	#[test]
	fn out_of_range_or_empty_presidio_entities_do_not_create_ghost_hits() {
		let entities = vec![
			PresidioEntity {
				entity_type: "PERSON".into(),
				start: 500,
				end: 510,
				score: 0.9,
			},
			PresidioEntity {
				entity_type: "PERSON".into(),
				start: 3,
				end: 3,
				score: 0.9,
			},
			PresidioEntity {
				entity_type: "PERSON".into(),
				start: 8,
				end: 4,
				score: 0.9,
			},
		];
		let outcome = inspect(
			"hello world",
			&Default::default(),
			&default_rules(),
			&entities,
			b"k",
		);
		assert_eq!(outcome.action, Action::Allow);
		assert!(outcome.hits.is_empty());
		assert_eq!(outcome.output, "hello world");
	}

	#[test]
	fn metadata_markings_and_caveats_honour_dlp_rules_without_mangling_text() {
		let mut metadata = std::collections::BTreeMap::new();
		metadata.insert("classification".into(), "PROTECTED//CABINET".into());

		let logged = inspect("clean summary text", &metadata, &default_rules(), &[], b"k");
		assert_eq!(logged.highest_marking, Some(Marking::Protected));
		assert_eq!(logged.action, Action::Log);
		assert_eq!(logged.output, "clean summary text");
		assert!(logged.hits.iter().any(|h| h.kind == HitKind::Marking));
		assert!(logged.hits.iter().any(|h| h.kind == HitKind::Caveat));

		let mut rules = default_rules();
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Caveat)
			.unwrap()
			.action = Action::Block;
		let blocked = inspect("clean summary text", &metadata, &rules, &[], b"k");
		assert_eq!(blocked.action, Action::Block);
		assert!(blocked.output.is_empty());
		assert!(blocked.hits.iter().any(|h| h.kind == HitKind::Caveat));
	}

	#[test]
	fn text_caveats_are_redacted_with_exact_spans_when_configured() {
		let mut rules = default_rules();
		rules
			.iter_mut()
			.find(|r| r.kind == HitKind::Caveat)
			.unwrap()
			.action = Action::Redact;
		let outcome = inspect(
			"Briefing AUSTEO and CABINET note",
			&Default::default(),
			&rules,
			&[],
			b"k",
		);
		assert_eq!(outcome.action, Action::Redact);
		assert_eq!(outcome.output, "Briefing [redacted] and [redacted] note");
		let caveat_hits: Vec<_> = outcome
			.hits
			.iter()
			.filter(|h| h.kind == HitKind::Caveat)
			.collect();
		assert_eq!(caveat_hits.len(), 2);
		assert!(
			caveat_hits
				.iter()
				.all(|h| h.preview == "[redacted]" && h.end > h.start)
		);
	}
}
