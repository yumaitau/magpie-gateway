//! Presidio analyzer JSON, merged by the DLP engine.
//!
//! The portal calls the community images under ghcr.io/data-privacy-stack
//! when an analyzer URL is configured. This module only builds and parses
//! the JSON so the checksum recognisers do not depend on Presidio being up.
//! Microsoft's mcr.microsoft.com/presidio images are not referenced. Upstream
//! Presidio says those tags are no longer updated.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresidioEntity {
	pub entity_type: String,
	pub start: usize,
	pub end: usize,
	pub score: f32,
}

pub fn analyzer_request(text: &str) -> serde_json::Value {
	serde_json::json!({
		"text": text,
		"language": "en"
	})
}

pub fn anonymizer_request(text: &str, entities: &[PresidioEntity]) -> serde_json::Value {
	let analyzer_results: Vec<serde_json::Value> = entities
		.iter()
		.map(|entity| {
			serde_json::json!({
				"entity_type": entity.entity_type,
				"start": entity.start,
				"end": entity.end,
				"score": entity.score
			})
		})
		.collect();
	serde_json::json!({
		"text": text,
		"analyzer_results": analyzer_results,
		"anonymizers": {
			"DEFAULT": { "type": "replace", "new_value": "[redacted]" }
		}
	})
}

/// Cap entities parsed from a single Presidio response to bound CPU and memory.
const MAX_ENTITIES: usize = 1000;

pub fn parse_analyzer_response(body: &str) -> crate::Result<Vec<PresidioEntity>> {
	let value: serde_json::Value = serde_json::from_str(body)?;
	let items = value
		.as_array()
		.ok_or_else(|| crate::Error::Msg("Presidio analyzer response was not a list".into()))?;
	let mut entities = Vec::new();
	for item in items {
		let Some(start) = item
			.get("start")
			.and_then(|value| value.as_u64())
			.and_then(|v| usize::try_from(v).ok())
		else {
			continue;
		};
		let Some(end) = item
			.get("end")
			.and_then(|value| value.as_u64())
			.and_then(|v| usize::try_from(v).ok())
		else {
			continue;
		};
		if start >= end {
			continue;
		}
		let entity_type = item
			.get("entity_type")
			.and_then(|value| value.as_str())
			.map(|raw| {
				raw
					.chars()
					.filter(|c| !c.is_control())
					.collect::<String>()
					.trim()
					.chars()
					.take(64)
					.collect::<String>()
			})
			.filter(|s| !s.is_empty())
			.unwrap_or_else(|| "UNKNOWN".to_string());
		let raw_score = item
			.get("score")
			.and_then(|value| value.as_f64())
			.unwrap_or(0.0);
		let score = if raw_score.is_finite() {
			raw_score as f32
		} else {
			0.0
		};
		entities.push(PresidioEntity {
			entity_type,
			start,
			end,
			score,
		});
		if entities.len() >= MAX_ENTITIES {
			break;
		}
	}
	Ok(entities)
}

pub const ANALYZER_IMAGE: &str = "ghcr.io/data-privacy-stack/presidio-analyzer:latest";
pub const ANONYMIZER_IMAGE: &str = "ghcr.io/data-privacy-stack/presidio-anonymizer:latest";

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_an_analyzer_list() {
		let body = r#"[{"entity_type":"EMAIL_ADDRESS","start":0,"end":7,"score":0.8}]"#;
		let entities = parse_analyzer_response(body).unwrap();
		assert_eq!(entities[0].entity_type, "EMAIL_ADDRESS");
		assert_eq!(entities[0].end, 7);
	}

	#[test]
	fn images_are_the_community_registry() {
		assert!(ANALYZER_IMAGE.starts_with("ghcr.io/data-privacy-stack/"));
		assert!(!ANALYZER_IMAGE.contains("mcr.microsoft.com"));
		assert!(!ANONYMIZER_IMAGE.contains("mcr.microsoft.com"));
	}

	#[test]
	fn ignores_malformed_or_inverted_spans_and_caps_entity_count() {
		let body = r#"[
			{"entity_type":"BAD_EMPTY","start":5,"end":5,"score":0.9},
			{"entity_type":"BAD_INVERTED","start":9,"end":2,"score":0.9},
			{"entity_type":"BAD_MISSING","score":0.9},
			{"entity_type":"PERSON","start":1,"end":6,"score":0.85}
		]"#;
		let entities = parse_analyzer_response(body).unwrap();
		assert_eq!(entities.len(), 1);
		assert_eq!(entities[0].entity_type, "PERSON");

		let many: Vec<_> = (0..1500)
			.map(|i| serde_json::json!({"entity_type":"PERSON","start":i,"end":i+1,"score":0.5}))
			.collect();
		let capped = parse_analyzer_response(&serde_json::to_string(&many).unwrap()).unwrap();
		assert_eq!(capped.len(), MAX_ENTITIES);
	}

	#[test]
	fn sanitises_control_chars_and_bounds_entity_type() {
		let long_type = format!("  AU_\n\r\t{}  ", "X".repeat(120));
		let body = serde_json::json!([
			{"entity_type": long_type, "start": 0, "end": 5, "score": 0.9},
			{"entity_type": "\n\t\r", "start": 6, "end": 10, "score": 0.8}
		])
		.to_string();
		let entities = parse_analyzer_response(&body).unwrap();
		assert_eq!(entities.len(), 2);
		assert!(!entities[0].entity_type.chars().any(char::is_control));
		assert_eq!(entities[0].entity_type.chars().count(), 64);
		assert!(entities[0].entity_type.starts_with("AU_XXX"));
		assert_eq!(entities[1].entity_type, "UNKNOWN");
	}
}
