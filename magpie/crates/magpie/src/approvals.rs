//! Approval queue for MCP servers, tools and models.
//!
//! Unapproved names are denied. Approval produces the CEL allow list the
//! proxy can attach, and a record that includes the DTA use-case fields.

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::policy::tool_allow_list;
use crate::register::UseCase;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemKind {
	McpServer,
	Tool,
	Model,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalStatus {
	Pending,
	Approved,
	Rejected,
	Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
	pub id: String,
	pub kind: ItemKind,
	pub name: String,
	pub business_owner: String,
	pub purpose: String,
	pub classification: String,
	pub expires_on: String,
	pub status: ApprovalStatus,
	pub use_case: UseCase,
}

pub fn validate(approval: &Approval) -> crate::Result<()> {
	if approval.name.trim().is_empty()
		|| approval.business_owner.trim().is_empty()
		|| approval.purpose.trim().is_empty()
	{
		return Err(crate::Error::Msg(
			"An approval needs a name, a business owner and a purpose.".into(),
		));
	}
	if approval.classification.trim().is_empty() {
		return Err(crate::Error::Msg(
			"An approval needs a data classification.".into(),
		));
	}
	if approval.name.len() > 200
		|| approval.business_owner.len() > 200
		|| approval.purpose.len() > 1000
		|| approval.classification.len() > 100
		|| approval.use_case.reference.len() > 200
		|| approval.use_case.owner_email.len() > 254
	{
		return Err(crate::Error::Msg(
			"Approval fields exceed maximum allowed length.".into(),
		));
	}
	if [
		approval.name.as_str(),
		approval.business_owner.as_str(),
		approval.classification.as_str(),
		approval.use_case.reference.as_str(),
		approval.use_case.owner_email.as_str(),
	]
	.iter()
	.any(|value| value.chars().any(char::is_control))
		|| approval
			.purpose
			.chars()
			.any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
	{
		return Err(crate::Error::Msg(
			"Approval fields cannot contain control characters.".into(),
		));
	}
	NaiveDate::parse_from_str(&approval.expires_on, "%Y-%m-%d")
		.map_err(|_| crate::Error::Msg("Expiry must be a date in YYYY-MM-DD form.".into()))?;
	if approval.use_case.reference.trim().is_empty()
		|| approval.use_case.owner_email.trim().is_empty()
	{
		return Err(crate::Error::Msg(
			"The use-case register entry needs an agency identifier and an owner email.".into(),
		));
	}
	Ok(())
}

pub fn effective_status(approval: &Approval, today: NaiveDate) -> ApprovalStatus {
	if approval.status != ApprovalStatus::Approved {
		return approval.status;
	}
	match NaiveDate::parse_from_str(&approval.expires_on, "%Y-%m-%d") {
		Ok(expiry) if expiry >= today => ApprovalStatus::Approved,
		_ => ApprovalStatus::Expired,
	}
}

pub fn is_approved(items: &[Approval], kind: ItemKind, name: &str, today: NaiveDate) -> bool {
	items.iter().any(|item| {
		item.kind == kind
			&& item.name == name
			&& effective_status(item, today) == ApprovalStatus::Approved
	})
}

pub fn cel_for_approved_tools(items: &[Approval], today: NaiveDate) -> String {
	let names: Vec<String> = items
		.iter()
		.filter(|item| {
			item.kind == ItemKind::Tool && effective_status(item, today) == ApprovalStatus::Approved
		})
		.map(|item| item.name.clone())
		.collect::<std::collections::BTreeSet<_>>()
		.into_iter()
		.collect();
	tool_allow_list(&names)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::register::UseCase;

	fn sample(status: ApprovalStatus, expires_on: &str) -> Approval {
		Approval {
			id: "example".into(),
			kind: ItemKind::Tool,
			name: "example_search".into(),
			business_owner: "Alex Nguyen".into(),
			purpose: "Example search over approved notes.".into(),
			classification: "OFFICIAL".into(),
			expires_on: expires_on.into(),
			status,
			use_case: UseCase::example(),
		}
	}

	#[test]
	fn pending_and_expired_tools_are_not_approved() {
		let today = NaiveDate::from_ymd_opt(2026, 10, 9).unwrap();
		let items = vec![
			sample(ApprovalStatus::Pending, "2027-01-01"),
			sample(ApprovalStatus::Approved, "2026-01-01"),
			sample(ApprovalStatus::Approved, "invalid"),
		];
		assert!(!is_approved(
			&items,
			ItemKind::Tool,
			"example_search",
			today
		));
		assert_eq!(cel_for_approved_tools(&items, today), "false");
	}

	#[test]
	fn approved_tool_generates_an_allow_list() {
		let today = NaiveDate::from_ymd_opt(2026, 10, 9).unwrap();
		let items = vec![sample(ApprovalStatus::Approved, "2027-01-01")];
		assert!(is_approved(&items, ItemKind::Tool, "example_search", today));
		assert_eq!(
			cel_for_approved_tools(&items, today),
			"mcp.tool.name in ['example_search']"
		);
	}

	#[test]
	fn approved_tools_allow_list_is_sorted_and_deduplicated() {
		let today = NaiveDate::from_ymd_opt(2026, 10, 9).unwrap();
		let mut zebra = sample(ApprovalStatus::Approved, "2027-01-01");
		zebra.name = "zebra_tool".into();
		let mut alpha = sample(ApprovalStatus::Approved, "2027-01-01");
		alpha.name = "alpha_tool".into();
		let mut dup = sample(ApprovalStatus::Approved, "2028-01-01");
		dup.name = "zebra_tool".into();
		assert_eq!(
			cel_for_approved_tools(&[zebra, alpha, dup], today),
			"mcp.tool.name in ['alpha_tool', 'zebra_tool']"
		);
	}

	#[test]
	fn rejects_control_characters_and_oversized_fields() {
		let ok = sample(ApprovalStatus::Pending, "2027-01-01");
		assert!(validate(&ok).is_ok());

		let mut bad_ctrl = ok.clone();
		bad_ctrl.name = "tool\nname".into();
		assert!(validate(&bad_ctrl).is_err());

		let mut bad_null = ok.clone();
		bad_null.purpose = "notes\0hidden".into();
		assert!(validate(&bad_null).is_err());

		let mut too_long = ok.clone();
		too_long.name = "a".repeat(201);
		assert!(validate(&too_long).is_err());
	}
}
