//! Australian identifier recognisers.
//!
//! Checksums are implemented only where an official algorithm was found.
//! Everything else is a format or labelled-field match, and the code says so.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IdentifierKind {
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Confidence {
	/// Checksum matched a published algorithm.
	Checksum,
	/// Shape matched a published format. No checksum exists, or none was present.
	Format,
	/// A labelled field with no published format for that jurisdiction.
	Labelled,
	/// Street, state and postcode sitting together. Not a geocoder.
	Heuristic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuHit {
	pub kind: IdentifierKind,
	pub start: usize,
	pub end: usize,
	pub confidence: Confidence,
	pub note: &'static str,
}

/// ABN modulus 89. Source: Australian Business Register, "Format of the ABN"
/// <https://abr.business.gov.au/Help/AbnFormat>.
pub fn abn_valid(digits: &[u8]) -> bool {
	if digits.len() != 11 || digits.iter().any(|d| *d > 9) {
		return false;
	}
	let weights = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
	let mut sum = 0i32;
	for (index, weight) in weights.iter().enumerate() {
		let mut value = digits[index] as i32;
		if index == 0 {
			value -= 1;
		}
		sum += value * weight;
	}
	sum % 89 == 0
}

/// ACN modified modulus 10. Source: ASIC Datastream Messages Specification
/// Version 2.80, Appendix B.
pub fn acn_valid(digits: &[u8]) -> bool {
	if digits.len() != 9 || digits.iter().any(|d| *d > 9) {
		return false;
	}
	let weights = [8, 7, 6, 5, 4, 3, 2, 1];
	let sum: i32 = digits[..8]
		.iter()
		.zip(weights)
		.map(|(digit, weight)| *digit as i32 * weight)
		.sum();
	let check = (10 - (sum % 10)) % 10;
	check == digits[8] as i32
}

/// Medicare card check digit. Source: Australian Digital Health Agency,
/// "Use of HIs in Health Software Systems, Conformance Requirements" v3.0,
/// Appendix E (a NEHTA-era profile). This is not a Services Australia page.
/// The first digit must be 2 to 6. The ninth digit is the check digit.
/// The tenth is the issue number. An eleventh individual reference number
/// is optional and is not part of the checksum.
pub fn medicare_valid(digits: &[u8]) -> bool {
	if digits.len() != 10 && digits.len() != 11 {
		return false;
	}
	if digits.iter().any(|d| *d > 9) || !(2..=6).contains(&digits[0]) {
		return false;
	}
	let weights = [1, 3, 7, 9, 1, 3, 7, 9];
	let sum: i32 = digits[..8]
		.iter()
		.zip(weights)
		.map(|(digit, weight)| *digit as i32 * weight)
		.sum();
	sum % 10 == digits[8] as i32
}

/// Candidate filter used by Bower. This is not a published ATO verification
/// service and is deliberately labelled heuristic. A labelled TFN is still
/// detected when it fails this filter. Repeated placeholder digits are excluded.
fn tfn_candidate(digits: &[u8]) -> bool {
	if !matches!(digits.len(), 8 | 9)
		|| digits.iter().any(|d| *d > 9)
		|| digits.iter().all(|d| *d == digits[0])
	{
		return false;
	}
	let weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
	let offset = 9 - digits.len();
	digits
		.iter()
		.zip(&weights[offset..])
		.map(|(d, w)| u32::from(*d) * w)
		.sum::<u32>()
		% 11
		== 0
}

/// ADHA IHI profile: 16 digits, 800360 prefix, Luhn check digit.
/// https://implementer.digitalhealth.gov.au/resources/hi-service-ihi-lookup-test-cases
pub fn ihi_valid(digits: &[u8]) -> bool {
	digits.len() == 16 && digits.starts_with(&[8, 0, 0, 3, 6, 0]) && luhn(digits)
}

fn luhn(digits: &[u8]) -> bool {
	if digits.is_empty() || digits.iter().any(|d| *d > 9) {
		return false;
	}
	digits
		.iter()
		.rev()
		.enumerate()
		.map(|(i, d)| {
			let n = u32::from(*d) * if i % 2 == 1 { 2 } else { 1 };
			if n > 9 { n - 9 } else { n }
		})
		.sum::<u32>()
		% 10
		== 0
}

fn scan_payment_and_ihi(run: &Run, hits: &mut Vec<AuHit>) -> bool {
	let digits: Vec<u8> = run.digits.bytes().map(|b| b - b'0').collect();
	if ihi_valid(&digits) {
		push_hit(
			hits,
			IdentifierKind::Ihi,
			run,
			Confidence::Checksum,
			"IHI: 800360 prefix, 16 digits and Luhn; does not prove issuance or ownership.",
		);
		return true;
	}
	if (13..=16).contains(&digits.len())
		&& matches!(digits[0], 3..=6)
		&& luhn(&digits)
		&& !digits.iter().all(|d| *d == digits[0])
	{
		push_hit(
			hits,
			IdentifierKind::PaymentCard,
			run,
			Confidence::Checksum,
			"Payment card candidate: length, issuer prefix and Luhn; not account verification.",
		);
		return true;
	}
	false
}

fn scan_additional(text: &str, hits: &mut Vec<AuHit>) {
	static EMAIL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let email = EMAIL.get_or_init(|| {
		regex::Regex::new(r"(?i)\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+\b").unwrap()
	});
	for m in email.find_iter(text) {
		hits.push(AuHit {
			kind: IdentifierKind::Email,
			start: m.start(),
			end: m.end(),
			confidence: Confidence::Format,
			note: "Email address shape; no identity verification.",
		});
	}
	static DVA: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let dva = DVA.get_or_init(|| {
		regex::Regex::new(
			r"(?i)\b(?:DVA|veterans? affairs)(?:\s+(?:file|number|no\.?|card))*[\s:#\-\u{2010}-\u{2013}]+([A-Z][A-Z0-9]{5,9})\b",
		)
		.unwrap()
	});
	for c in dva.captures_iter(text) {
		let m = c.get(1).unwrap();
		// Australian DVA file numbers combine a state prefix with digits; skip
		// plain English words like "Veterans Affairs department" or "DVA review".
		if m.as_str().bytes().filter(u8::is_ascii_digit).count() < 3 {
			continue;
		}
		hits.push(AuHit {
			kind: IdentifierKind::Dva,
			start: m.start(),
			end: m.end(),
			confidence: Confidence::Labelled,
			note: "Labelled DVA identifier candidate; no checksum or entitlement verification.",
		});
	}
}

/// ICAO Doc 9303 Part 3 check digit. Weights 7, 3, 1. Digits are themselves,
/// A to Z are 10 to 35, and `<` is 0.
pub fn mrz_check_digit(data: &str) -> Option<u8> {
	let weights = [7u32, 3, 1];
	let mut sum = 0u32;
	for (index, character) in data.chars().enumerate() {
		let value = match character {
			'0'..='9' => character as u32 - '0' as u32,
			'A'..='Z' => character as u32 - 'A' as u32 + 10,
			'<' => 0,
			_ => return None,
		};
		sum += value * weights[index % 3];
	}
	Some((sum % 10) as u8)
}

#[derive(Debug, Clone, Copy)]
pub struct Jurisdiction {
	pub code: &'static str,
	pub name: &'static str,
	pub checksum: &'static str,
	pub format: &'static str,
	pub citation: &'static str,
}

/// What each jurisdiction publishes. Patterns are not invented to fill gaps.
pub fn driver_licence_jurisdictions() -> &'static [Jurisdiction] {
	&[
		Jurisdiction {
			code: "VIC",
			name: "Victoria",
			checksum: "No official checksum was found.",
			format: "Usually nine digits.",
			citation: "https://www.vic.gov.au/dgs-proof-identity-verification-user-guide",
		},
		Jurisdiction {
			code: "NSW",
			name: "New South Wales",
			checksum: "No official checksum was found.",
			format: "Service NSW describes a licence number and a separate card number. It does not state a digit length in the pages reviewed.",
			citation: "https://www.service.nsw.gov.au/guide/data-breaches",
		},
		Jurisdiction {
			code: "QLD",
			name: "Queensland",
			checksum: "No official checksum was found.",
			format: "No official format statement was found.",
			citation: "https://austroads.gov.au/drivers-and-vehicles/registration-and-licensing/australian-driver-licensing",
		},
		Jurisdiction {
			code: "SA",
			name: "South Australia",
			checksum: "No official checksum was found.",
			format: "No official format statement was found.",
			citation: "https://austroads.gov.au/drivers-and-vehicles/registration-and-licensing/australian-driver-licensing",
		},
		Jurisdiction {
			code: "WA",
			name: "Western Australia",
			checksum: "No official checksum was found.",
			format: "No official format statement was found.",
			citation: "https://austroads.gov.au/drivers-and-vehicles/registration-and-licensing/australian-driver-licensing",
		},
		Jurisdiction {
			code: "TAS",
			name: "Tasmania",
			checksum: "No official checksum was found.",
			format: "No official format statement was found.",
			citation: "https://austroads.gov.au/drivers-and-vehicles/registration-and-licensing/australian-driver-licensing",
		},
		Jurisdiction {
			code: "NT",
			name: "Northern Territory",
			checksum: "No official checksum was found.",
			format: "No official format statement was found.",
			citation: "https://austroads.gov.au/drivers-and-vehicles/registration-and-licensing/australian-driver-licensing",
		},
		Jurisdiction {
			code: "ACT",
			name: "Australian Capital Territory",
			checksum: "No official checksum was found.",
			format: "No official format statement was found.",
			citation: "https://austroads.gov.au/drivers-and-vehicles/registration-and-licensing/australian-driver-licensing",
		},
	]
}

struct Run {
	digits: String,
	start: usize,
	end: usize,
	separated: bool,
}

#[derive(Clone, Copy)]
struct DigitGroup {
	start: usize,
	end: usize,
	sep_before: u8,
}

struct DigitChain {
	groups: Vec<DigitGroup>,
}

impl DigitChain {
	fn span_run(&self, text: &str, from: usize, to: usize) -> Option<Run> {
		let start = self.groups[from].start;
		let end = self.groups[to].end;
		let mut digits = String::new();
		for group in &self.groups[from..=to] {
			digits.push_str(&text[group.start..group.end]);
			if digits.len() > 16 {
				return None;
			}
		}
		if !(6..=16).contains(&digits.len()) {
			return None;
		}
		Some(Run {
			digits,
			start,
			end,
			separated: to > from,
		})
	}
}

fn is_invisible(ch: char) -> bool {
	matches!(
		ch,
		'\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'
	)
}

fn digit_separator(tail: &str) -> Option<(usize, u8)> {
	let first = tail.chars().next()?;
	if matches!(
		first,
		' ' | '\u{00A0}' | '\u{2007}' | '\u{2009}' | '\u{202F}'
	) {
		return Some((first.len_utf8(), b' '));
	}
	if matches!(
		first,
		'-' | '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2212}'
	) {
		return Some((first.len_utf8(), b'-'));
	}
	// Invisible format characters inserted between digits must not split an identifier.
	let mut len = 0usize;
	let mut count = 0usize;
	for ch in tail.chars() {
		if is_invisible(ch) && count < 4 {
			len += ch.len_utf8();
			count += 1;
		} else {
			break;
		}
	}
	if len > 0 { Some((len, b'-')) } else { None }
}

fn digit_chains(text: &str) -> Vec<DigitChain> {
	const MAX_CHAIN_GROUPS: usize = 64;
	let bytes = text.as_bytes();
	let mut chains = Vec::new();
	let mut index = 0;
	while index < bytes.len() {
		if !bytes[index].is_ascii_digit() {
			index += 1;
			continue;
		}
		let mut groups = Vec::new();
		let mut sep_before = 0u8;
		while index < bytes.len() && groups.len() < MAX_CHAIN_GROUPS {
			let g_start = index;
			while index < bytes.len() && bytes[index].is_ascii_digit() {
				index += 1;
			}
			groups.push(DigitGroup {
				start: g_start,
				end: index,
				sep_before,
			});
			if let Some((sep_len, sep_byte)) = digit_separator(&text[index..])
				&& index + sep_len < bytes.len()
				&& bytes[index + sep_len].is_ascii_digit()
			{
				sep_before = sep_byte;
				index += sep_len;
				continue;
			}
			break;
		}
		if !groups.is_empty() {
			chains.push(DigitChain { groups });
		}
	}
	chains
}

fn window(text: &str, start: usize, end: usize) -> String {
	let mut from = start.saturating_sub(64);
	while !text.is_char_boundary(from) {
		from -= 1;
	}
	let mut to = (end + 64).min(text.len());
	while !text.is_char_boundary(to) {
		to += 1;
	}
	text[from..to]
		.chars()
		.filter(|ch| !is_invisible(*ch))
		.map(|ch| ch.to_ascii_lowercase())
		.collect()
}

fn contains_any(window: &str, words: &[&str]) -> bool {
	words.iter().any(|word| window.contains(word))
}

/// Match an alphabetic label or acronym without matching inside a longer word
/// (for example "ABN:" or "ABN12..." match, while "abnormal" does not).
fn contains_label(window: &str, words: &[&str]) -> bool {
	let bytes = window.as_bytes();
	words.iter().any(|word| {
		let mut from = 0;
		while let Some(offset) = window[from..].find(word) {
			let start = from + offset;
			let end = start + word.len();
			let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphabetic();
			let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphabetic();
			if before_ok && after_ok {
				return true;
			}
			from = end;
		}
		false
	})
}

fn contains_word(window: &str, words: &[&str]) -> bool {
	let bytes = window.as_bytes();
	words.iter().any(|word| {
		let mut from = 0;
		while let Some(offset) = window[from..].find(word) {
			let start = from + offset;
			let end = start + word.len();
			let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
			let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
			if before_ok && after_ok {
				return true;
			}
			from = end;
		}
		false
	})
}

fn push_hit(
	hits: &mut Vec<AuHit>,
	kind: IdentifierKind,
	run: &Run,
	confidence: Confidence,
	note: &'static str,
) {
	if hits
		.iter()
		.any(|hit| hit.start == run.start && hit.end == run.end && hit.kind == kind)
	{
		return;
	}
	hits.push(AuHit {
		kind,
		start: run.start,
		end: run.end,
		confidence,
		note,
	});
}

fn scan_run(
	text: &str,
	run: &Run,
	sub_window: bool,
	has_crn_label: bool,
	has_licence_label: bool,
	has_account_label: bool,
	hits: &mut Vec<AuHit>,
) -> bool {
	let before_len = hits.len();
	let around = window(text, run.start, run.end);
	let digits: Vec<u8> = run.digits.bytes().map(|byte| byte - b'0').collect();
	if digits.len() == 11
		&& abn_valid(&digits)
		&& (run.separated || contains_label(&around, &["abn", "australian business number"]))
	{
		push_hit(
			hits,
			IdentifierKind::Abn,
			run,
			Confidence::Checksum,
			"ABN modulus 89, ABR format note",
		);
	}
	if digits.len() == 9
		&& acn_valid(&digits)
		&& ((!sub_window && run.separated)
			|| contains_label(&around, &["acn", "australian company number"]))
	{
		push_hit(
			hits,
			IdentifierKind::Acn,
			run,
			Confidence::Checksum,
			"ACN modified modulus 10, ASIC Datastream Appendix B",
		);
	}
	if (digits.len() == 10 || digits.len() == 11) && medicare_valid(&digits) {
		push_hit(
			hits,
			IdentifierKind::Medicare,
			run,
			Confidence::Checksum,
			"Medicare check digit from the ADHA conformance profile, Appendix E",
		);
	}
	let labelled_tfn = contains_label(&around, &["tfn", "tax file"]);
	if (digits.len() == 8 || digits.len() == 9)
		&& (labelled_tfn || (!sub_window && tfn_candidate(&digits)))
	{
		push_hit(
			hits,
			IdentifierKind::Tfn,
			run,
			if labelled_tfn {
				Confidence::Labelled
			} else {
				Confidence::Heuristic
			},
			"TFN candidate: labelled length or Bower-compatible mod-11 heuristic; not ATO verification.",
		);
	}
	if digits.len() == 6
		&& (run.separated || contains_label(&around, &["bsb"]))
		&& contains_label(&around, &["bsb", "bank state branch"])
	{
		push_hit(
			hits,
			IdentifierKind::Bsb,
			run,
			Confidence::Format,
			"BSB is six digits. AusPayNet publishes no account-number checksum.",
		);
	}
	let _ = scan_payment_and_ihi(run, hits);
	if has_crn_label {
		scan_crn_run(text, run, &around, hits);
	}
	if has_licence_label {
		scan_licence_run(run, &around, hits);
	}
	if has_account_label {
		scan_account_run(run, &around, hits);
	}
	hits.len() > before_len
}

pub fn scan(text: &str) -> Vec<AuHit> {
	let mut hits = Vec::new();
	scan_phone(text, &mut hits);
	let lower = text.to_ascii_lowercase();
	let has_crn_label =
		lower.contains("crn") || lower.contains("centrelink") || lower.contains("customer reference");
	let has_licence_label = lower.contains("licence") || lower.contains("license");
	let has_account_label = lower.contains("account") || lower.contains("acct");

	for chain in digit_chains(text) {
		let count = chain.groups.len();
		let chain_start = chain.groups[0].start;
		let chain_end = chain.groups[count - 1].end;
		let full_matched = chain.span_run(text, 0, count - 1).is_some_and(|run| {
			scan_run(
				text,
				&run,
				false,
				has_crn_label,
				has_licence_label,
				has_account_label,
				&mut hits,
			)
		});
		let covered_by_phone = hits.iter().any(|hit| {
			hit.kind == IdentifierKind::Phone && hit.start <= chain_start && hit.end >= chain_end
		});
		if !full_matched && !covered_by_phone && count >= 2 {
			// Adjacent space-separated numeric tokens (e.g. a year followed by an ABN or a
			// BSB followed by an account number) can merge into one chain; test non-overlapping
			// space-delimited sub-spans longest-first without splitting hyphenated tokens.
			let mut matched_spans: Vec<(usize, usize)> = Vec::new();
			for span_len in (1..count).rev() {
				for from in 0..=count - span_len {
					let to = from + span_len - 1;
					if (from > 0 && chain.groups[from].sep_before != b' ')
						|| (to + 1 < count && chain.groups[to + 1].sep_before != b' ')
					{
						continue;
					}
					let Some(run) = chain.span_run(text, from, to) else {
						continue;
					};
					if matched_spans
						.iter()
						.any(|&(s, e)| run.start < e && run.end > s)
					{
						continue;
					}
					if scan_run(
						text,
						&run,
						true,
						has_crn_label,
						has_licence_label,
						has_account_label,
						&mut hits,
					) {
						matched_spans.push((run.start, run.end));
					}
				}
			}
		}
	}
	scan_additional(text, &mut hits);
	scan_passport(text, &mut hits);
	scan_mrz(text, &mut hits);
	scan_address(text, &mut hits);
	hits.sort_by_key(|hit| (hit.start, hit.end));
	hits
}

fn scan_crn_run(text: &str, run: &Run, around_base: &str, hits: &mut Vec<AuHit>) {
	let bytes = text.as_bytes();
	if run.digits.len() != 9 || run.end >= bytes.len() || !bytes[run.end].is_ascii_alphabetic() {
		return;
	}
	let end = run.end + 1;
	if end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
		return;
	}
	let _ = around_base;
	let around = window(text, run.start, end);
	if contains_label(&around, &["crn", "centrelink", "customer reference"])
		&& !hits
			.iter()
			.any(|hit| hit.kind == IdentifierKind::Crn && hit.start == run.start && hit.end == end)
	{
		hits.push(AuHit {
			kind: IdentifierKind::Crn,
			start: run.start,
			end,
			confidence: Confidence::Format,
			note: "CRN is 9 digits and a letter. Services Australia does not publish a checksum.",
		});
	}
}

fn scan_passport(text: &str, hits: &mut Vec<AuHit>) {
	let bytes = text.as_bytes();
	let mut index = 0;
	while index < bytes.len() {
		let before_ok = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
		if before_ok && bytes[index].is_ascii_alphabetic() && index + 8 <= bytes.len() {
			let letters = if index + 1 < bytes.len() && bytes[index + 1].is_ascii_alphabetic() {
				2
			} else {
				1
			};
			let digit_at = index + letters;
			if digit_at + 7 <= bytes.len()
				&& bytes[digit_at..digit_at + 7]
					.iter()
					.all(|b| b.is_ascii_digit())
			{
				let number_end = digit_at + 7;
				let after_ok = number_end == bytes.len() || !bytes[number_end].is_ascii_alphanumeric();
				let around = window(text, index, number_end);
				if after_ok && contains_any(&around, &["passport"]) {
					hits.push(AuHit {
						kind: IdentifierKind::Passport,
						start: index,
						end: number_end,
						confidence: Confidence::Format,
						note: "Printed passport number shape. DFAT cites ICAO 9303. The check digit applies to the MRZ, not this printed form.",
					});
				}
				if number_end < bytes.len()
					&& (bytes[number_end] == b'<' || bytes[number_end].is_ascii_digit())
				{
					let field_end = if bytes[number_end] == b'<' {
						number_end + 1
					} else {
						number_end
					};
					// 9-character MRZ field then a check digit.
					if field_end < bytes.len() && bytes[field_end].is_ascii_digit() {
						let field = &text[index..field_end];
						let padded = if field.chars().count() == 8 {
							format!("{field}<")
						} else {
							field.to_string()
						};
						let hit_end = field_end + 1;
						if padded.chars().count() == 9
							&& mrz_check_digit(&padded.to_ascii_uppercase()) == Some(bytes[field_end] - b'0')
							&& !hits.iter().any(|hit| {
								hit.kind == IdentifierKind::PassportMrz && hit.start == index && hit.end == hit_end
							}) {
							hits.push(AuHit {
								kind: IdentifierKind::PassportMrz,
								start: index,
								end: hit_end,
								confidence: Confidence::Checksum,
								note: "ICAO Doc 9303 modulus 10 check digit, weights 7, 3, 1.",
							});
						}
					}
				}
				index = number_end;
				continue;
			}
		}
		index += 1;
	}
}

fn scan_mrz(text: &str, hits: &mut Vec<AuHit>) {
	let bytes = text.as_bytes();
	let mut index = 0;
	while index + 10 <= bytes.len() {
		let field_bytes = &bytes[index..index + 9];
		let check = bytes[index + 9];
		// Check bytes first: slicing the str here could split a multi-byte character.
		let field_ok = field_bytes
			.iter()
			.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'<');
		let field = if field_ok {
			std::str::from_utf8(field_bytes).unwrap_or("")
		} else {
			""
		};
		if field_ok
			&& check.is_ascii_digit()
			&& field.contains('<')
			&& field_bytes.iter().any(u8::is_ascii_digit)
			&& mrz_check_digit(field) == Some(check - b'0')
		{
			let end = index + 10;
			if !hits
				.iter()
				.any(|hit| hit.kind == IdentifierKind::PassportMrz && hit.start == index && hit.end == end)
			{
				hits.push(AuHit {
					kind: IdentifierKind::PassportMrz,
					start: index,
					end,
					confidence: Confidence::Checksum,
					note: "ICAO Doc 9303 modulus 10 check digit, weights 7, 3, 1.",
				});
			}
			index += 10;
			continue;
		}
		index += 1;
	}
}

fn scan_licence_run(run: &Run, around: &str, hits: &mut Vec<AuHit>) {
	if !contains_any(around, &["licence", "license"]) {
		return;
	}
	if contains_word(around, &["victoria", "vic"]) && run.digits.len() == 9 {
		push_hit(
			hits,
			IdentifierKind::DriverLicence,
			run,
			Confidence::Format,
			"Victoria usually uses nine digits. No official checksum was found.",
		);
	} else if contains_word(
		around,
		&[
			"nsw",
			"qld",
			"sa",
			"wa",
			"tas",
			"nt",
			"act",
			"new south wales",
			"queensland",
			"south australia",
			"western australia",
			"tasmania",
			"northern territory",
			"australian capital territory",
		],
	) {
		push_hit(
			hits,
			IdentifierKind::DriverLicence,
			run,
			Confidence::Labelled,
			"Labelled driver licence number. That jurisdiction has not published a checksum or a digit length we can rely on.",
		);
	}
}

fn scan_phone(text: &str, hits: &mut Vec<AuHit>) {
	// ACMA numbering plan patterns. Require a separator, area-code brackets or
	// +61 prefix for landlines and 13/180 numbers so bare digit strings are not
	// treated as phone numbers.
	static PHONE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let pattern = PHONE.get_or_init(|| {
		regex::Regex::new(
			r"(?x)
		(?:\+61[\s\-\u{2010}-\u{2013}\u{2212}]?\(?0?\)?[\s\-\u{2010}-\u{2013}\u{2212}]?[2-4789](?:[\s\-\u{2010}-\u{2013}\u{2212}]?\d){8}\b)
		| (?:\(0[2378]\)[\s\-\u{2010}-\u{2013}\u{2212}]?\d{4}[\s\-\u{2010}-\u{2013}\u{2212}]?\d{4}\b)
		| (?:\b0[2378][\s\-\u{2010}-\u{2013}\u{2212}]\d{4}[\s\-\u{2010}-\u{2013}\u{2212}]?\d{4}\b)
		| (?:\b0[2378](?:[\s\-\u{2010}-\u{2013}\u{2212}]\d){8}\b)
		| (?:\b04(?:[\s\-\u{2010}-\u{2013}\u{2212}]?\d){8}\b)
		| (?:\b09(?:[\s\-\u{2010}-\u{2013}\u{2212}]?\d){8}\b)
		| (?:\b1300(?:[\s\-\u{2010}-\u{2013}\u{2212}]?\d){6}\b)
		| (?:\b1800(?:[\s\-\u{2010}-\u{2013}\u{2212}]?\d){6}\b)
		| (?:\b13[\s\-\u{2010}-\u{2013}\u{2212}]\d{2}[\s\-\u{2010}-\u{2013}\u{2212}]?\d{2}\b)
		| (?:\b13(?:[\s\-\u{2010}-\u{2013}\u{2212}]\d){4}\b)
		| (?:\b180[\s\-\u{2010}-\u{2013}\u{2212}]\d{4}\b)
		| (?:\b180(?:[\s\-\u{2010}-\u{2013}\u{2212}]\d){4}\b)
		",
		)
		.expect("phone pattern")
	});
	for found in pattern.find_iter(text) {
		hits.push(AuHit {
			kind: IdentifierKind::Phone,
			start: found.start(),
			end: found.end(),
			confidence: Confidence::Format,
			note: "ACMA numbering plan shape (geographic, mobile, 13/1300/180/1800, or 09).",
		});
	}
}

fn scan_address(text: &str, hits: &mut Vec<AuHit>) {
	static ADDRESS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let pattern = ADDRESS.get_or_init(|| {
		regex::Regex::new(
			r"(?i)\b(?:street|st|road|rd|avenue|ave|drive|dr|court|ct|parade|pde|crescent|cres|lane|place|pl|terrace|tce|highway|hwy|boulevard|blvd|circuit|cct|way)\b.{0,40}\b(?:NSW|VIC|QLD|SA|WA|TAS|NT|ACT)\b\s+\d{4}\b",
		)
		.expect("address pattern")
	});
	for found in pattern.find_iter(text) {
		hits.push(AuHit {
			kind: IdentifierKind::Address,
			start: found.start(),
			end: found.end(),
			confidence: Confidence::Heuristic,
			note: "Street suffix, state and postcode. This is a heuristic, not an official address parser.",
		});
	}
}

fn scan_account_run(run: &Run, around: &str, hits: &mut Vec<AuHit>) {
	if (6..=10).contains(&run.digits.len()) {
		let already_bsb = hits
			.iter()
			.any(|hit| hit.kind == IdentifierKind::Bsb && hit.start == run.start && hit.end == run.end);
		if already_bsb {
			return;
		}
		if contains_any(around, &["account", "acct"]) {
			push_hit(
				hits,
				IdentifierKind::AccountNumber,
				run,
				Confidence::Format,
				"Account number length only. AusPayNet does not publish a checksum.",
			);
		}
	}
}

#[cfg(test)]
mod tests {
	#[test]
	fn multi_byte_characters_never_split_a_slice() {
		// Coding agents send em dashes, arrows and emoji next to numbers.
		let base =
			"ABN 12 000 000 041 and passport L898902C<3 — see TFN 123 456 782 → Medicare 2123 45670 1 ✅";
		for at in 0..=base.len() {
			if !base.is_char_boundary(at) {
				continue;
			}
			for insert in ["—", "→", "✅", "é"] {
				let text = format!("{}{insert}{}", &base[..at], &base[at..]);
				let _ = super::scan(&text);
				let padded = format!("{}{text}", "—".repeat(30));
				let _ = super::scan(&padded);
			}
		}
	}

	use super::*;

	#[test]
	fn abn_vector_matches_the_abr_weights() {
		assert!(abn_valid(&[1, 2, 0, 0, 0, 0, 0, 0, 0, 4, 1]));
		assert!(abn_valid(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
		assert!(!abn_valid(&[1, 2, 0, 0, 0, 0, 0, 0, 0, 4, 2]));
	}

	#[test]
	fn acn_vector_matches_the_asic_weights() {
		assert!(acn_valid(&[1, 2, 3, 4, 5, 6, 7, 8, 0]));
		assert!(!acn_valid(&[1, 2, 3, 4, 5, 6, 7, 8, 1]));
	}

	#[test]
	fn medicare_vector_matches_the_adha_weights() {
		assert!(medicare_valid(&[2, 4, 2, 8, 7, 7, 8, 1, 3, 1]));
		assert!(!medicare_valid(&[1, 4, 2, 8, 7, 7, 8, 1, 3, 1]));
		assert!(!medicare_valid(&[2, 4, 2, 8, 7, 7, 8, 1, 4, 1]));
	}

	#[test]
	fn icao_sample_check_digit() {
		assert_eq!(mrz_check_digit("L898902C<"), Some(3));
	}

	#[test]
	fn scanner_finds_published_checksums_and_skips_tfn_checksum() {
		let text = "Example ABN 12 000 000 041 and ACN 123 456 780 and Medicare 2428 7781 3 1. TFN 12345678. BSB 123-456 account 12345678.";
		let hits = scan(text);
		assert!(
			hits
				.iter()
				.any(|hit| hit.kind == IdentifierKind::Abn && hit.confidence == Confidence::Checksum)
		);
		assert!(hits.iter().any(|hit| hit.kind == IdentifierKind::Acn));
		assert!(hits.iter().any(|hit| hit.kind == IdentifierKind::Medicare));
		assert!(
			hits
				.iter()
				.any(|hit| hit.kind == IdentifierKind::Tfn && hit.confidence == Confidence::Labelled)
		);
		assert!(hits.iter().any(|hit| hit.kind == IdentifierKind::Bsb));
		assert!(
			hits
				.iter()
				.any(|hit| hit.note.contains("not ATO verification"))
		);
	}

	#[test]
	fn crn_passport_phone_address_and_victoria_licence() {
		let text = "Centrelink CRN 123 456 789A. Passport N1234567. Call 0412 345 678. 1 Example Street VIC 2600. Victoria driver licence 123456789.";
		let hits = scan(text);
		assert!(hits.iter().any(|hit| hit.kind == IdentifierKind::Crn));
		assert!(hits.iter().any(|hit| hit.kind == IdentifierKind::Passport));
		assert!(hits.iter().any(|hit| hit.kind == IdentifierKind::Phone));
		assert!(hits.iter().any(|hit| hit.kind == IdentifierKind::Address));
		assert!(
			hits.iter().any(
				|hit| hit.kind == IdentifierKind::DriverLicence && hit.confidence == Confidence::Format
			)
		);
	}

	#[test]
	fn mrz_checksum_is_detected() {
		let hits = scan("MRZ L898902C<3");
		assert!(
			hits
				.iter()
				.any(|hit| hit.kind == IdentifierKind::PassportMrz)
		);
	}

	#[test]
	fn every_state_and_territory_is_listed_without_a_made_up_checksum() {
		let rows = driver_licence_jurisdictions();
		assert_eq!(rows.len(), 8);
		assert!(
			rows
				.iter()
				.all(|row| row.checksum.contains("No official checksum"))
		);
		assert!(
			rows
				.iter()
				.any(|row| row.code == "VIC" && row.format.contains("nine"))
		);
	}
}

#[cfg(test)]
mod australian_privacy_tests {
	use super::*;
	#[test]
	fn healthcare_identifiers_detect_without_labels_and_reject_bad_checksums() {
		assert!(
			scan("2428778131")
				.iter()
				.any(|h| h.kind == IdentifierKind::Medicare)
		);
		assert!(
			!scan("2428778141")
				.iter()
				.any(|h| h.kind == IdentifierKind::Medicare)
		);
		assert!(
			scan("8003601240025671")
				.iter()
				.any(|h| h.kind == IdentifierKind::Ihi)
		);
		assert!(
			scan("8003 6012 4002 5671")
				.iter()
				.any(|h| h.kind == IdentifierKind::Ihi)
		);
		assert!(
			!scan("8003601240025672")
				.iter()
				.any(|h| h.kind == IdentifierKind::Ihi)
		);
		assert!(
			!scan("80036012400256710")
				.iter()
				.any(|h| h.kind == IdentifierKind::Ihi)
		);
	}
	#[test]
	fn tfn_detection_is_a_candidate_check_and_labels_protect_invalid_numbers() {
		assert!(
			scan("TFN 12345678")
				.iter()
				.any(|h| h.kind == IdentifierKind::Tfn && h.confidence == Confidence::Labelled)
		);
		assert!(
			scan("123456782")
				.iter()
				.any(|h| h.kind == IdentifierKind::Tfn && h.confidence == Confidence::Heuristic)
		);
		assert!(
			!scan("000000000")
				.iter()
				.any(|h| h.kind == IdentifierKind::Tfn)
		);
	}
	#[test]
	fn additional_detectors_cover_synthetic_contact_financial_and_veteran_data() {
		let hits = scan("Contact alex@example.test; card 4111 1111 1111 1111; DVA N123456A");
		for kind in [
			IdentifierKind::Email,
			IdentifierKind::PaymentCard,
			IdentifierKind::Dva,
		] {
			assert!(hits.iter().any(|h| h.kind == kind), "{kind:?}");
		}
	}

	#[test]
	fn bsb_and_account_number_together_are_both_detected_without_double_tagging_bsb() {
		let text = "Please pay BSB 062-000 Account 12345678 today.";
		let hits = scan(text);
		let bsb: Vec<_> = hits
			.iter()
			.filter(|h| h.kind == IdentifierKind::Bsb)
			.collect();
		let acct: Vec<_> = hits
			.iter()
			.filter(|h| h.kind == IdentifierKind::AccountNumber)
			.collect();
		assert_eq!(bsb.len(), 1);
		assert_eq!(&text[bsb[0].start..bsb[0].end], "062-000");
		assert_eq!(acct.len(), 1);
		assert_eq!(&text[acct[0].start..acct[0].end], "12345678");
	}

	#[test]
	fn landlines_parenthesised_area_codes_and_short_numbers_match_without_bare_digits() {
		for sample in [
			"Call 02 9123 4567",
			"Call (02) 9123 4567",
			"Call 03-9000-1234",
			"Call +61 2 9123 4567",
			"Call +61 412 345 678",
			"Call 13 11 14",
			"Call 1300 123 456",
			"Call 1800 123 456",
			"Call 180 1234",
		] {
			assert!(
				scan(sample).iter().any(|h| h.kind == IdentifierKind::Phone),
				"expected phone hit for: {sample}"
			);
		}
		assert!(
			!scan("Reference 0212345678")
				.iter()
				.any(|h| h.kind == IdentifierKind::Phone)
		);
		assert!(
			!scan("Code 131114")
				.iter()
				.any(|h| h.kind == IdentifierKind::Phone)
		);
	}

	#[test]
	fn passport_matches_at_end_of_string_and_respects_boundaries() {
		let end_of_str = "My passport is N1234567";
		let hits = scan(end_of_str);
		assert!(hits.iter().any(|h| {
			h.kind == IdentifierKind::Passport && &end_of_str[h.start..h.end] == "N1234567"
		}));
		let two_letter = "Passport PA1234567";
		let hits = scan(two_letter);
		assert!(hits.iter().any(|h| {
			h.kind == IdentifierKind::Passport && &two_letter[h.start..h.end] == "PA1234567"
		}));
		// Should not match inside a longer token.
		assert!(
			!scan("Passport REFPA123456789")
				.iter()
				.any(|h| h.kind == IdentifierKind::Passport)
		);
	}

	#[test]
	fn driver_licence_jurisdictions_use_word_boundaries() {
		// "service", "was", "account", "message" must not falsely trigger VIC/WA/ACT/SA.
		let prose = "This software licence was granted for service account 123456789.";
		assert!(
			!scan(prose)
				.iter()
				.any(|h| h.kind == IdentifierKind::DriverLicence)
		);
		let nsw = "NSW driver licence 12345678";
		assert!(
			scan(nsw)
				.iter()
				.any(|h| h.kind == IdentifierKind::DriverLicence)
		);
		let vic = "VIC licence 123456789";
		assert!(
			scan(vic)
				.iter()
				.any(|h| h.kind == IdentifierKind::DriverLicence && h.confidence == Confidence::Format)
		);
	}

	#[test]
	fn crn_requires_trailing_boundary_after_letter() {
		assert!(
			scan("Centrelink CRN 123 456 789A.")
				.iter()
				.any(|h| h.kind == IdentifierKind::Crn)
		);
		assert!(
			!scan("Centrelink reference 123456789ABC")
				.iter()
				.any(|h| h.kind == IdentifierKind::Crn)
		);
	}

	#[test]
	fn adjacent_numbers_do_not_hide_abn_medicare_bsb_or_account_and_abbreviated_streets_match() {
		let fy_abn = "FY 2026 12 000 000 041";
		let abn_hits = scan(fy_abn);
		assert!(
			abn_hits
				.iter()
				.any(|h| h.kind == IdentifierKind::Abn && &fy_abn[h.start..h.end] == "12 000 000 041"),
			"{abn_hits:?}"
		);

		let order_abn = "Order 123456 12 000 000 041";
		assert!(
			scan(order_abn)
				.iter()
				.any(|h| h.kind == IdentifierKind::Abn)
		);

		let case_med = "Case 42 2428 7781 3 1";
		assert!(
			scan(case_med)
				.iter()
				.any(|h| h.kind == IdentifierKind::Medicare)
		);

		let bsb_acct = "BSB 062-000 12345678 account";
		let ba_hits = scan(bsb_acct);
		assert!(
			ba_hits
				.iter()
				.any(|h| h.kind == IdentifierKind::Bsb && &bsb_acct[h.start..h.end] == "062-000"),
			"{ba_hits:?}"
		);
		assert!(
			ba_hits
				.iter()
				.any(|h| h.kind == IdentifierKind::AccountNumber && &bsb_acct[h.start..h.end] == "12345678"),
			"{ba_hits:?}"
		);

		// Payment cards, phone numbers and hyphenated reference numbers must not split
		// into false-positive sub-window hits.
		assert!(
			!scan("Call 02 9000 1234")
				.iter()
				.any(|h| h.kind == IdentifierKind::Tfn)
		);
		assert!(
			!scan("Card 4111 1111 1111 1111")
				.iter()
				.any(|h| h.kind == IdentifierKind::Tfn)
		);
		assert!(scan("Ref 123-456-780-999").is_empty());
		assert!(scan("Ref 123 456 780 999").is_empty());

		let dated_med = "Invoice 2026-01-15 2123 45670 1";
		assert!(
			scan(dated_med)
				.iter()
				.any(|h| h.kind == IdentifierKind::Medicare && &dated_med[h.start..h.end] == "2123 45670 1")
		);

		// Common Australian abbreviated street suffixes match.
		for addr in [
			"10 Marine Pde, Southport QLD 4215",
			"5 Collins Cres, Canberra ACT 2600",
			"22 Harbour Tce, Sydney NSW 2000",
		] {
			assert!(
				scan(addr).iter().any(|h| h.kind == IdentifierKind::Address),
				"expected address match for {addr}"
			);
		}
	}

	#[test]
	fn dva_mrz_and_acronym_labels_avoid_false_positives_and_duplicate_hits() {
		// English prose after "Veterans Affairs" / "DVA" must not match as a DVA file number.
		for prose in [
			"Department of Veterans Affairs contact details",
			"Veterans Affairs department review",
			"DVA number required before submission",
		] {
			assert!(
				!scan(prose).iter().any(|h| h.kind == IdentifierKind::Dva),
				"unexpected DVA hit for prose: {prose}"
			);
		}
		// Labelled "DVA No. ..." with a dot still matches real digit-bearing DVA numbers.
		let dva_dot = "DVA No. N123456A";
		assert!(
			scan(dva_dot)
				.iter()
				.any(|h| h.kind == IdentifierKind::Dva && &dva_dot[h.start..h.end] == "N123456A")
		);

		// 9-character passport MRZ + check digit at the very end of string matches.
		let check = mrz_check_digit("PA1234567").unwrap();
		let mrz_end = format!("PA1234567{check}");
		assert!(
			scan(&mrz_end).iter().any(
				|h| h.kind == IdentifierKind::PassportMrz && &mrz_end[h.start..h.end] == mrz_end.as_str()
			),
			"expected PassportMrz hit at end of string for {mrz_end}"
		);

		// 8-char passport + '<' + check digit produces exactly one PassportMrz hit (no duplicate).
		let check8 = mrz_check_digit("N1234567<").unwrap();
		let mrz8 = format!("N1234567<{check8}");
		let mrz_hits: Vec<_> = scan(&mrz8)
			.into_iter()
			.filter(|h| h.kind == IdentifierKind::PassportMrz)
			.collect();
		assert_eq!(
			mrz_hits.len(),
			1,
			"expected single MRZ hit, got {mrz_hits:?}"
		);

		// Pure angle-bracket filler with trailing 0 must not trigger PassportMrz.
		assert!(
			!scan("<<<<<<<<<0")
				.iter()
				.any(|h| h.kind == IdentifierKind::PassportMrz)
		);

		// Acronym labels do not match inside longer words like "abnormal" or "acne",
		// while direct prefixes like "ABN12000000041" still match.
		assert!(
			!scan("An abnormal value 12000000041 was observed.")
				.iter()
				.any(|h| h.kind == IdentifierKind::Abn)
		);
		assert!(
			!scan("Treatment for acne 123456780 completed.")
				.iter()
				.any(|h| h.kind == IdentifierKind::Acn)
		);
		assert!(
			scan("ABN12000000041")
				.iter()
				.any(|h| h.kind == IdentifierKind::Abn)
		);
	}

	#[test]
	fn unicode_spaces_dashes_and_zero_width_characters_do_not_bypass_au_detectors() {
		let nbsp_abn = "ABN 51\u{00A0}824\u{00A0}753\u{00A0}556";
		let abn_hits = scan(nbsp_abn);
		assert!(
			abn_hits.iter().any(|h| h.kind == IdentifierKind::Abn
				&& &nbsp_abn[h.start..h.end] == "51\u{00A0}824\u{00A0}753\u{00A0}556"),
			"{abn_hits:?}"
		);

		let endash_tfn = "TF\u{200B}N 123\u{2013}456\u{2013}782";
		assert!(
			scan(endash_tfn)
				.iter()
				.any(|h| h.kind == IdentifierKind::Tfn && h.confidence == Confidence::Labelled)
		);

		let zwsp_tfn = "123\u{200B}456\u{200B}782";
		let zwsp_hits = scan(zwsp_tfn);
		assert!(
			zwsp_hits
				.iter()
				.any(|h| h.kind == IdentifierKind::Tfn && &zwsp_tfn[h.start..h.end] == zwsp_tfn),
			"{zwsp_hits:?}"
		);

		let nbsp_medicare = "Medicare 2428\u{202F}7781\u{202F}3\u{202F}1";
		assert!(
			scan(nbsp_medicare)
				.iter()
				.any(|h| h.kind == IdentifierKind::Medicare)
		);

		let endash_bsb = "BSB 062\u{2013}000";
		assert!(
			scan(endash_bsb)
				.iter()
				.any(|h| h.kind == IdentifierKind::Bsb && &endash_bsb[h.start..h.end] == "062\u{2013}000")
		);

		let nbsp_card = "Card 4111\u{00A0}1111\u{00A0}1111\u{00A0}1111";
		assert!(
			scan(nbsp_card)
				.iter()
				.any(|h| h.kind == IdentifierKind::PaymentCard)
		);

		let nbsp_ihi = "8003\u{00A0}6012\u{00A0}4002\u{00A0}5671";
		assert!(scan(nbsp_ihi).iter().any(|h| h.kind == IdentifierKind::Ihi));

		let endash_phone = "Call 02\u{2013}9123\u{2013}4567 or 0412\u{2011}345\u{2011}678";
		assert_eq!(
			scan(endash_phone)
				.iter()
				.filter(|h| h.kind == IdentifierKind::Phone)
				.count(),
			2
		);

		// Redaction over NBSP/zero-width spans slices valid UTF-8 boundaries cleanly.
		let redacted = crate::dlp::inspect(
			"Pay ABN 51\u{00A0}824\u{00A0}753\u{00A0}556 TFN 123\u{200B}456\u{200B}782",
			&Default::default(),
			&crate::dlp::default_rules(),
			&[],
			b"k",
		);
		assert!(!redacted.output.contains("824"));
		assert!(!redacted.output.contains("456"));
		assert!(redacted.output.contains("[redacted]"));
	}
}
