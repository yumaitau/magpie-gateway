//! Protective markings from the current PSPF guidance.
//!
//! Sources used on 9 October 2026:
//! - Australian Government Style Manual, "Security classifications and
//!   protective markings", updated 23 September 2026. It says it matches the
//!   2026 PSPF, sections 9.2 to 9.6.
//!   <https://www.stylemanual.gov.au/writing-and-designing-content/security-classifications-and-protective-markings>
//! - PSPF Policy 8 (2018.8) still appears in search indexes and uses
//!   "or higher". The 2026 files were not fully opened. Where the two
//!   differ, the code follows the Style Manual and says so.
//!
//! OFFICIAL and UNOFFICIAL are not security classifications. The order
//! below is Magpie's operational order so "and above" has a meaning. It is
//! not a number printed in the PSPF.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Marking {
	Unofficial = 0,
	Official = 1,
	OfficialSensitive = 2,
	Protected = 3,
	Secret = 4,
	TopSecret = 5,
}

impl Marking {
	pub fn as_str(self) -> &'static str {
		match self {
			Self::Unofficial => "UNOFFICIAL",
			Self::Official => "OFFICIAL",
			Self::OfficialSensitive => "OFFICIAL: Sensitive",
			Self::Protected => "PROTECTED",
			Self::Secret => "SECRET",
			Self::TopSecret => "TOP SECRET",
		}
	}

	pub fn is_security_classification(self) -> bool {
		matches!(
			self,
			Self::OfficialSensitive | Self::Protected | Self::Secret | Self::TopSecret
		)
	}

	pub fn at_least(self, floor: Self) -> bool {
		self as u8 >= floor as u8
	}

	pub fn parse(text: &str) -> Option<Self> {
		let cleaned: String = text.chars().filter(|ch| !is_invisible(*ch)).collect();
		let normalised = cleaned
			.split_whitespace()
			.collect::<Vec<_>>()
			.join(" ")
			.to_ascii_uppercase();
		match normalised.as_str() {
			"UNOFFICIAL" => Some(Self::Unofficial),
			"OFFICIAL" => Some(Self::Official),
			"OFFICIAL: SENSITIVE" | "OFFICIAL:SENSITIVE" => Some(Self::OfficialSensitive),
			"PROTECTED" => Some(Self::Protected),
			"SECRET" => Some(Self::Secret),
			"TOP SECRET" => Some(Self::TopSecret),
			_ => None,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Caveat {
	ExclusiveFor,
	Cabinet,
	Austeo,
	Agao,
	Rel,
}

impl Caveat {
	pub fn as_str(self) -> &'static str {
		match self {
			Self::ExclusiveFor => "EXCLUSIVE FOR",
			Self::Cabinet => "CABINET",
			Self::Austeo => "AUSTEO",
			Self::Agao => "AGAO",
			Self::Rel => "REL",
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum InfoMarker {
	LegalPrivilege,
	LegislativeSecrecy,
	PersonalPrivacy,
}

impl InfoMarker {
	pub fn as_str(self) -> &'static str {
		match self {
			Self::LegalPrivilege => "Legal Privilege",
			Self::LegislativeSecrecy => "Legislative Secrecy",
			Self::PersonalPrivacy => "Personal Privacy",
		}
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkingHit {
	pub marking: Marking,
	pub start: usize,
	pub end: usize,
	/// True when the match was `OFFICIAL:Sensitive` without the Style Manual space.
	pub spacing_variant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectiveMarking {
	pub markings: Vec<MarkingHit>,
	pub caveats: Vec<Caveat>,
	pub info_markers: Vec<InfoMarker>,
}

impl ProtectiveMarking {
	pub fn highest(&self) -> Option<Marking> {
		self.markings.iter().map(|hit| hit.marking).max()
	}
}

const MARKING_PATTERNS: &[(&str, Marking, bool)] = &[
	("OFFICIAL: Sensitive", Marking::OfficialSensitive, false),
	("OFFICIAL: SENSITIVE", Marking::OfficialSensitive, false),
	("OFFICIAL:Sensitive", Marking::OfficialSensitive, true),
	("OFFICIAL:SENSITIVE", Marking::OfficialSensitive, true),
	("TOP SECRET", Marking::TopSecret, false),
	("PROTECTED", Marking::Protected, false),
	("SECRET", Marking::Secret, false),
	("UNOFFICIAL", Marking::Unofficial, false),
	("OFFICIAL", Marking::Official, false),
];

fn is_invisible(ch: char) -> bool {
	matches!(
		ch,
		'\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'
	)
}

/// Strip invisible format characters and collapse Unicode whitespace runs into single
/// ASCII spaces while preserving exact UTF-8 byte spans back into `text`.
fn normalise_with_spans(text: &str) -> (String, Vec<(usize, usize)>) {
	let mut norm = String::with_capacity(text.len());
	let mut spans = Vec::with_capacity(text.len());
	let mut chars = text.char_indices().peekable();
	while let Some((start, ch)) = chars.next() {
		if is_invisible(ch) {
			continue;
		}
		if ch.is_whitespace() {
			let mut end = start + ch.len_utf8();
			while let Some(&(next_start, next_ch)) = chars.peek() {
				if is_invisible(next_ch) || next_ch.is_whitespace() {
					end = next_start + next_ch.len_utf8();
					chars.next();
				} else {
					break;
				}
			}
			norm.push(' ');
			spans.push((start, end));
		} else {
			let end = start + ch.len_utf8();
			norm.push(ch);
			for _ in 0..ch.len_utf8() {
				spans.push((start, end));
			}
		}
	}
	(norm, spans)
}

fn occupied(hits: &[MarkingHit], start: usize, end: usize) -> bool {
	hits.iter().any(|hit| start < hit.end && end > hit.start)
}

pub fn scan_text(text: &str) -> ProtectiveMarking {
	let (norm, spans) = normalise_with_spans(text);
	let mut markings = Vec::new();
	for (pattern, marking, variant) in MARKING_PATTERNS {
		let mut from = 0;
		while let Some(found) = norm[from..].find(pattern) {
			let n_start = from + found;
			let n_end = n_start + pattern.len();
			if boundary_ok(&norm, n_start, n_end) {
				let start = spans[n_start].0;
				let end = spans[n_end - 1].1;
				if !occupied(&markings, start, end) {
					markings.push(MarkingHit {
						marking: *marking,
						start,
						end,
						spacing_variant: *variant,
					});
				}
			}
			from = n_end;
		}
	}
	markings.sort_by_key(|hit| hit.start);
	let mut caveats = Vec::new();
	for (caveat, _, _) in scan_caveat_spans_norm(&norm, &spans) {
		if !caveats.contains(&caveat) {
			caveats.push(caveat);
		}
	}
	ProtectiveMarking {
		markings,
		caveats,
		info_markers: scan_info_markers_norm(&norm),
	}
}

fn boundary_ok(text: &str, start: usize, end: usize) -> bool {
	let before = !text[..start]
		.chars()
		.next_back()
		.is_some_and(char::is_alphanumeric);
	let after = !text[end..]
		.chars()
		.next()
		.is_some_and(char::is_alphanumeric);
	before && after
}

pub fn scan_caveat_spans(text: &str) -> Vec<(Caveat, usize, usize)> {
	let (norm, spans) = normalise_with_spans(text);
	scan_caveat_spans_norm(&norm, &spans)
}

fn scan_caveat_spans_norm(norm: &str, orig: &[(usize, usize)]) -> Vec<(Caveat, usize, usize)> {
	static REL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let mut spans = Vec::new();
	for (pattern, caveat) in [
		("EXCLUSIVE FOR", Caveat::ExclusiveFor),
		("CABINET", Caveat::Cabinet),
		("AUSTEO", Caveat::Austeo),
		("AGAO", Caveat::Agao),
	] {
		let mut from = 0;
		while let Some(offset) = norm[from..].find(pattern) {
			let n_start = from + offset;
			let n_end = n_start + pattern.len();
			if boundary_ok(norm, n_start, n_end) {
				spans.push((caveat, orig[n_start].0, orig[n_end - 1].1));
			}
			from = n_end;
		}
	}
	let rel = REL.get_or_init(|| regex::Regex::new(r"\bREL\b").expect("rel"));
	for matched in rel.find_iter(norm) {
		if matched.start() < matched.end() {
			spans.push((
				Caveat::Rel,
				orig[matched.start()].0,
				orig[matched.end() - 1].1,
			));
		}
	}
	spans.sort_by_key(|(_, start, _)| *start);
	spans
}

fn scan_info_markers_norm(norm: &str) -> Vec<InfoMarker> {
	let mut found = Vec::new();
	for (pattern, marker) in [
		("Legal Privilege", InfoMarker::LegalPrivilege),
		("LEGAL PRIVILEGE", InfoMarker::LegalPrivilege),
		("Legislative Secrecy", InfoMarker::LegislativeSecrecy),
		("LEGISLATIVE SECRECY", InfoMarker::LegislativeSecrecy),
		("Personal Privacy", InfoMarker::PersonalPrivacy),
		("PERSONAL PRIVACY", InfoMarker::PersonalPrivacy),
	] {
		if found.contains(&marker) {
			continue;
		}
		let mut from = 0;
		while let Some(offset) = norm[from..].find(pattern) {
			let start = from + offset;
			let end = start + pattern.len();
			if boundary_ok(norm, start, end) {
				found.push(marker);
				break;
			}
			from = end;
		}
	}
	found
}

pub fn scan_metadata(metadata: &std::collections::BTreeMap<String, String>) -> ProtectiveMarking {
	let mut combined = ProtectiveMarking {
		markings: Vec::new(),
		caveats: Vec::new(),
		info_markers: Vec::new(),
	};
	for (key, value) in metadata {
		let key_lower = key.to_ascii_lowercase();
		if key_lower.contains("marking")
			|| key_lower.contains("classification")
			|| key_lower.contains("caveat")
		{
			let upper = value.to_ascii_uppercase();
			let scanned = scan_text(&upper);
			if let Some(marking) = Marking::parse(value) {
				combined.markings.push(MarkingHit {
					marking,
					start: 0,
					end: 0,
					spacing_variant: value.trim().eq_ignore_ascii_case("OFFICIAL:Sensitive"),
				});
			} else {
				combined.markings.extend(scanned.markings);
			}
			for caveat in scanned.caveats {
				if !combined.caveats.contains(&caveat) {
					combined.caveats.push(caveat);
				}
			}
			for marker in scanned.info_markers {
				if !combined.info_markers.contains(&marker) {
					combined.info_markers.push(marker);
				}
			}
		}
	}
	combined
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn sensitive_does_not_also_count_as_plain_official() {
		let found = scan_text("OFFICIAL: Sensitive briefing");
		assert_eq!(found.markings.len(), 1);
		assert_eq!(found.highest(), Some(Marking::OfficialSensitive));
		assert!(found.highest().unwrap().is_security_classification());
	}

	#[test]
	fn plain_official_is_not_a_security_classification() {
		let found = scan_text("OFFICIAL record");
		assert_eq!(found.highest(), Some(Marking::Official));
		assert!(!Marking::Official.is_security_classification());
		assert!(!Marking::Official.at_least(Marking::OfficialSensitive));
	}

	#[test]
	fn protected_and_above_and_caveats() {
		let found = scan_text("PROTECTED//AUSTEO and CABINET, REL AUS/NZL");
		assert!(found.highest().unwrap().at_least(Marking::Protected));
		assert!(found.caveats.contains(&Caveat::Austeo));
		assert!(found.caveats.contains(&Caveat::Cabinet));
		assert!(found.caveats.contains(&Caveat::Rel));
	}

	#[test]
	fn secretariat_is_not_secret() {
		let found = scan_text("the secretariat met");
		assert!(found.markings.is_empty());
	}

	#[test]
	fn metadata_marking_is_read() {
		let mut metadata = std::collections::BTreeMap::new();
		metadata.insert("x-protective-marking".to_string(), "PROTECTED".to_string());
		let found = scan_metadata(&metadata);
		assert_eq!(found.highest(), Some(Marking::Protected));
	}

	#[test]
	fn info_markers_are_not_classifications() {
		let found = scan_text("Personal Privacy");
		assert!(found.markings.is_empty());
		assert_eq!(found.info_markers, vec![InfoMarker::PersonalPrivacy]);
	}

	#[test]
	fn caveat_scan_continues_past_non_boundary_prefix() {
		let found = scan_text("CABINETRY supplier reviewed CABINET papers and AGAO notes");
		assert!(found.caveats.contains(&Caveat::Cabinet));
		assert!(found.caveats.contains(&Caveat::Agao));
		let none = scan_text("CABINETRY workshop");
		assert!(none.caveats.is_empty());
	}

	#[test]
	fn metadata_reads_highest_marking_across_multiple_headers() {
		let mut metadata = std::collections::BTreeMap::new();
		metadata.insert("classification".to_string(), "OFFICIAL".to_string());
		metadata.insert(
			"x-protective-marking".to_string(),
			"PROTECTED//AUSTEO".to_string(),
		);
		metadata.insert("x-caveat".to_string(), "AUSTEO".to_string());
		let found = scan_metadata(&metadata);
		assert_eq!(found.highest(), Some(Marking::Protected));
		assert_eq!(found.caveats, vec![Caveat::Austeo]);
	}

	#[test]
	fn all_caps_official_sensitive_is_recognised() {
		let found = scan_text("OFFICIAL: SENSITIVE briefing note");
		assert_eq!(found.markings.len(), 1);
		assert_eq!(found.highest(), Some(Marking::OfficialSensitive));
		assert_eq!(
			Marking::parse("OFFICIAL: SENSITIVE"),
			Some(Marking::OfficialSensitive)
		);
	}

	#[test]
	fn metadata_handles_lowercase_markings_and_caveats_without_affecting_free_text() {
		assert_eq!(Marking::parse("protected"), Some(Marking::Protected));
		assert_eq!(
			Marking::parse("official: sensitive"),
			Some(Marking::OfficialSensitive)
		);
		assert_eq!(Marking::parse("top secret"), Some(Marking::TopSecret));

		let mut metadata = std::collections::BTreeMap::new();
		metadata.insert("classification".into(), "protected//austeo".into());
		let found = scan_metadata(&metadata);
		assert_eq!(found.highest(), Some(Marking::Protected));
		assert_eq!(found.caveats, vec![Caveat::Austeo]);

		// Free text remains case-sensitive so ordinary prose does not false-positive.
		assert!(
			scan_text("the secret recipe is protected")
				.markings
				.is_empty()
		);
	}

	#[test]
	fn spaceless_caps_official_sensitive_and_uppercase_info_markers_are_detected() {
		let found = scan_text("SEC=OFFICIAL:SENSITIVE // PERSONAL PRIVACY // LEGAL PRIVILEGE");
		assert_eq!(found.markings.len(), 1);
		assert_eq!(found.highest(), Some(Marking::OfficialSensitive));
		assert!(found.markings[0].spacing_variant);
		assert!(found.info_markers.contains(&InfoMarker::PersonalPrivacy));
		assert!(found.info_markers.contains(&InfoMarker::LegalPrivilege));
	}

	#[test]
	fn parse_handles_extra_whitespace_and_metadata_detects_lowercase_info_markers() {
		assert_eq!(
			Marking::parse("  OFFICIAL:   Sensitive  "),
			Some(Marking::OfficialSensitive)
		);
		assert_eq!(Marking::parse("TOP   SECRET"), Some(Marking::TopSecret));

		let mut metadata = std::collections::BTreeMap::new();
		metadata.insert(
			"x-magpie-caveat".into(),
			"personal privacy // legal privilege".into(),
		);
		let found = scan_metadata(&metadata);
		assert!(found.info_markers.contains(&InfoMarker::PersonalPrivacy));
		assert!(found.info_markers.contains(&InfoMarker::LegalPrivilege));

		let text = "PROTECTED//AUSTEO and CABINET (REL AUS)";
		let spans = scan_caveat_spans(text);
		let sliced: Vec<(Caveat, &str)> = spans.iter().map(|&(c, s, e)| (c, &text[s..e])).collect();
		assert_eq!(
			sliced,
			vec![
				(Caveat::Austeo, "AUSTEO"),
				(Caveat::Cabinet, "CABINET"),
				(Caveat::Rel, "REL"),
			]
		);
	}

	#[test]
	fn unicode_whitespace_and_zero_width_chars_do_not_bypass_pspf_markings_or_caveats() {
		let nbsp_sens = "OFFICIAL:\u{00A0}Sensitive briefing";
		let found = scan_text(nbsp_sens);
		assert_eq!(found.highest(), Some(Marking::OfficialSensitive));
		assert_eq!(
			&nbsp_sens[found.markings[0].start..found.markings[0].end],
			"OFFICIAL:\u{00A0}Sensitive"
		);

		let zwsp_prot = "PR\u{200B}OTECTED // CA\u{200B}BINET // EXCLUSIVE\u{00A0}FOR Ministers";
		let found = scan_text(zwsp_prot);
		assert_eq!(found.highest(), Some(Marking::Protected));
		assert_eq!(
			&zwsp_prot[found.markings[0].start..found.markings[0].end],
			"PR\u{200B}OTECTED"
		);
		assert!(found.caveats.contains(&Caveat::Cabinet));
		assert!(found.caveats.contains(&Caveat::ExclusiveFor));
		let caveat_spans = scan_caveat_spans(zwsp_prot);
		assert_eq!(
			&zwsp_prot[caveat_spans[0].1..caveat_spans[0].2],
			"CA\u{200B}BINET"
		);
		assert_eq!(
			&zwsp_prot[caveat_spans[1].1..caveat_spans[1].2],
			"EXCLUSIVE\u{00A0}FOR"
		);

		let top = scan_text("TOP\u{00A0}SECRET");
		assert_eq!(top.highest(), Some(Marking::TopSecret));
		assert_eq!(
			Marking::parse("PR\u{200B}OTECTED"),
			Some(Marking::Protected)
		);
		assert_eq!(
			Marking::parse("OFFICIAL:\u{00A0}Sensitive"),
			Some(Marking::OfficialSensitive)
		);
	}
}
