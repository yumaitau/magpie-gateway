//! A practical subset of SCIM 2.0 for users and groups.
//!
//! Covered: create, read, replace, delete, `userName eq` filters, startIndex
//! and count, and patch operations Entra and Okta use for `active`,
//! `displayName` and group `members`. This is not a full RFC 7644 implementation.

use chrono::Utc;
use rusqlite::params;
use serde_json::{Value, json};

use crate::audit::AuditEvent;
use crate::store::Store;
use crate::{Error, Result};

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS scim_users (
  id TEXT PRIMARY KEY,
  user_name TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  body TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scim_groups (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  body TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
"#;

#[derive(Debug, Clone, Default)]
pub struct Directory {
	pub users: Vec<Value>,
	pub groups: Vec<Value>,
}

impl Directory {
	pub fn create_user(&mut self, mut body: Value) -> Result<Value> {
		if !body.is_object() {
			return Err(Error::Msg("SCIM user body must be a JSON object.".into()));
		}
		let user_name = body
			.get("userName")
			.and_then(|value| value.as_str())
			.map(str::trim)
			.filter(|value| !value.is_empty())
			.ok_or_else(|| Error::Msg("SCIM user requires userName.".into()))?
			.to_string();
		if self.users.iter().any(|user| {
			user
				.get("userName")
				.and_then(|v| v.as_str())
				.is_some_and(|existing| existing.eq_ignore_ascii_case(&user_name))
		}) {
			return Err(Error::Msg("That userName already exists.".into()));
		}
		let id = crate::new_id();
		body["userName"] = json!(user_name);
		body["id"] = json!(id);
		body["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:User"]);
		let active = match body.get("active") {
			None | Some(Value::Null) => true,
			Some(val) => coerce_bool(val)?,
		};
		body["active"] = json!(active);
		self.users.push(body.clone());
		Ok(body)
	}

	pub fn get_user(&self, id: &str) -> Option<&Value> {
		self
			.users
			.iter()
			.find(|user| user.get("id").and_then(|v| v.as_str()) == Some(id))
	}

	pub fn replace_user(&mut self, id: &str, mut body: Value) -> Result<Value> {
		if !body.is_object() {
			return Err(Error::Msg("SCIM user body must be a JSON object.".into()));
		}
		let user_name = body
			.get("userName")
			.and_then(|value| value.as_str())
			.map(str::trim)
			.filter(|value| !value.is_empty())
			.ok_or_else(|| Error::Msg("SCIM user requires userName.".into()))?
			.to_string();
		let position = self
			.users
			.iter()
			.position(|user| user.get("id").and_then(|v| v.as_str()) == Some(id))
			.ok_or_else(|| Error::Msg("User not found.".into()))?;
		if self.users.iter().enumerate().any(|(idx, user)| {
			idx != position
				&& user
					.get("userName")
					.and_then(|v| v.as_str())
					.is_some_and(|existing| existing.eq_ignore_ascii_case(&user_name))
		}) {
			return Err(Error::Msg("That userName already exists.".into()));
		}
		body["userName"] = json!(user_name);
		body["id"] = json!(id);
		body["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:User"]);
		let active = match body.get("active") {
			None | Some(Value::Null) => true,
			Some(val) => coerce_bool(val)?,
		};
		body["active"] = json!(active);
		self.users[position] = body.clone();
		Ok(body)
	}

	pub fn delete_user(&mut self, id: &str) -> Result<()> {
		let before = self.users.len();
		self
			.users
			.retain(|user| user.get("id").and_then(|v| v.as_str()) != Some(id));
		if self.users.len() == before {
			return Err(Error::Msg("User not found.".into()));
		}
		Ok(())
	}

	pub fn list_users(&self, filter: Option<&str>, start_index: usize, count: usize) -> Value {
		let matched: Vec<&Value> = self
			.users
			.iter()
			.filter(|user| filter_matches(user, filter))
			.collect();
		page("User", &matched, start_index, count)
	}

	pub fn patch_user(&mut self, id: &str, patch: &Value) -> Result<Value> {
		let position = self
			.users
			.iter()
			.position(|user| user.get("id").and_then(|v| v.as_str()) == Some(id))
			.ok_or_else(|| Error::Msg("User not found.".into()))?;
		let mut candidate = self.users[position].clone();
		apply_patch(&mut candidate, patch, PatchTarget::User)?;
		let user_name = candidate
			.get("userName")
			.and_then(|v| v.as_str())
			.map(str::trim)
			.filter(|v| !v.is_empty())
			.ok_or_else(|| Error::Msg("SCIM user requires userName.".into()))?
			.to_string();
		if self.users.iter().enumerate().any(|(idx, user)| {
			idx != position
				&& user
					.get("userName")
					.and_then(|v| v.as_str())
					.is_some_and(|existing| existing.eq_ignore_ascii_case(&user_name))
		}) {
			return Err(Error::Msg("That userName already exists.".into()));
		}
		candidate["userName"] = json!(user_name);
		self.users[position] = candidate.clone();
		Ok(candidate)
	}

	pub fn create_group(&mut self, mut body: Value) -> Result<Value> {
		if !body.is_object() {
			return Err(Error::Msg("SCIM group body must be a JSON object.".into()));
		}
		let display = body
			.get("displayName")
			.and_then(|value| value.as_str())
			.map(str::trim)
			.filter(|value| !value.is_empty())
			.ok_or_else(|| Error::Msg("SCIM group requires displayName.".into()))?
			.to_string();
		match body.get("members") {
			None | Some(Value::Null) => body["members"] = json!([]),
			Some(Value::Array(arr)) => {
				if arr.iter().any(|item| !item.is_object()) {
					return Err(Error::Msg(
						"Every SCIM group member entry must be an object.".into(),
					));
				}
			},
			Some(_) => {
				return Err(Error::Msg("SCIM group members must be a list.".into()));
			},
		}
		let id = crate::new_id();
		body["displayName"] = json!(display);
		body["id"] = json!(id);
		body["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:Group"]);
		self.groups.push(body.clone());
		Ok(body)
	}

	pub fn list_groups(&self, start_index: usize, count: usize) -> Value {
		self.list_groups_filtered(None, start_index, count)
	}

	pub fn list_groups_filtered(
		&self,
		filter: Option<&str>,
		start_index: usize,
		count: usize,
	) -> Value {
		let matched: Vec<&Value> = self
			.groups
			.iter()
			.filter(|group| group_filter_matches(group, filter))
			.collect();
		page("Group", &matched, start_index, count)
	}

	pub fn get_group(&self, id: &str) -> Option<&Value> {
		self
			.groups
			.iter()
			.find(|group| group.get("id").and_then(|v| v.as_str()) == Some(id))
	}

	pub fn replace_group(&mut self, id: &str, mut body: Value) -> Result<Value> {
		if !body.is_object() {
			return Err(Error::Msg("SCIM group body must be a JSON object.".into()));
		}
		let display = body
			.get("displayName")
			.and_then(|value| value.as_str())
			.map(str::trim)
			.filter(|value| !value.is_empty())
			.ok_or_else(|| Error::Msg("SCIM group requires displayName.".into()))?
			.to_string();
		match body.get("members") {
			None | Some(Value::Null) => body["members"] = json!([]),
			Some(Value::Array(arr)) => {
				if arr.iter().any(|item| !item.is_object()) {
					return Err(Error::Msg(
						"Every SCIM group member entry must be an object.".into(),
					));
				}
			},
			Some(_) => {
				return Err(Error::Msg("SCIM group members must be a list.".into()));
			},
		}
		let position = self
			.groups
			.iter()
			.position(|group| group.get("id").and_then(|v| v.as_str()) == Some(id))
			.ok_or_else(|| Error::Msg("Group not found.".into()))?;
		body["displayName"] = json!(display);
		body["id"] = json!(id);
		body["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:Group"]);
		self.groups[position] = body.clone();
		Ok(body)
	}

	pub fn patch_group(&mut self, id: &str, patch: &Value) -> Result<Value> {
		let position = self
			.groups
			.iter()
			.position(|group| group.get("id").and_then(|v| v.as_str()) == Some(id))
			.ok_or_else(|| Error::Msg("Group not found.".into()))?;
		let mut candidate = self.groups[position].clone();
		apply_patch(&mut candidate, patch, PatchTarget::Group)?;
		let display = candidate
			.get("displayName")
			.and_then(|v| v.as_str())
			.map(str::trim)
			.filter(|v| !v.is_empty())
			.ok_or_else(|| Error::Msg("SCIM group requires displayName.".into()))?
			.to_string();
		candidate["displayName"] = json!(display);
		self.groups[position] = candidate.clone();
		Ok(candidate)
	}

	pub fn delete_group(&mut self, id: &str) -> Result<()> {
		let before = self.groups.len();
		self
			.groups
			.retain(|group| group.get("id").and_then(|v| v.as_str()) != Some(id));
		if self.groups.len() == before {
			return Err(Error::Msg("Group not found.".into()));
		}
		Ok(())
	}
}

fn parse_eq_filter(filter: &str) -> Option<(&str, &str)> {
	let mut filter = filter.trim();
	while filter.starts_with('(') && filter.ends_with(')') && filter.len() >= 2 {
		filter = filter[1..filter.len() - 1].trim();
	}
	let (attr, rest) = filter.split_once(char::is_whitespace)?;
	let rest = rest.trim_start();
	let (op, raw_val) = rest.split_once(char::is_whitespace)?;
	if !op.eq_ignore_ascii_case("eq") {
		return None;
	}
	let val = raw_val.trim();
	let val = val
		.strip_prefix('"')
		.and_then(|v| v.strip_suffix('"'))
		.or_else(|| val.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
		.unwrap_or(val);
	Some((attr, val))
}

fn filter_matches(user: &Value, filter: Option<&str>) -> bool {
	let Some(filter) = filter else {
		return true;
	};
	let Some((attr, wanted)) = parse_eq_filter(filter) else {
		return false;
	};
	let field = if attr.eq_ignore_ascii_case("userName") {
		"userName"
	} else if attr.eq_ignore_ascii_case("externalId") {
		"externalId"
	} else {
		return false;
	};
	user
		.get(field)
		.and_then(|value| value.as_str())
		.is_some_and(|existing| existing.eq_ignore_ascii_case(wanted))
}

fn group_filter_matches(group: &Value, filter: Option<&str>) -> bool {
	let Some(filter) = filter else {
		return true;
	};
	let Some((attr, wanted)) = parse_eq_filter(filter) else {
		return false;
	};
	let field = if attr.eq_ignore_ascii_case("displayName") {
		"displayName"
	} else if attr.eq_ignore_ascii_case("externalId") {
		"externalId"
	} else {
		return false;
	};
	group
		.get(field)
		.and_then(|value| value.as_str())
		.is_some_and(|existing| existing.eq_ignore_ascii_case(wanted))
}

fn coerce_bool(value: &Value) -> Result<bool> {
	match value {
		Value::Bool(flag) => Ok(*flag),
		// Entra ID SCIM provisioning may emit "True" / "False" strings for active.
		Value::String(text) if text.trim().eq_ignore_ascii_case("true") => Ok(true),
		Value::String(text) if text.trim().eq_ignore_ascii_case("false") => Ok(false),
		_ => Err(Error::Msg("SCIM active field must be a boolean.".into())),
	}
}

fn page(resource: &str, items: &[&Value], start_index: usize, count: usize) -> Value {
	let start = start_index.max(1);
	let slice_from = start - 1;
	let taken: Vec<&Value> = items
		.iter()
		.copied()
		.skip(slice_from)
		.take(count.clamp(1, 200))
		.collect();
	json!({
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
		"totalResults": items.len(),
		"startIndex": start,
		"itemsPerPage": taken.len(),
		"Resources": taken,
		"resourceType": resource
	})
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatchTarget {
	User,
	Group,
}

fn merge_group_members(target: &mut Value, value: Value, replace: bool) -> Result<()> {
	if replace {
		let Some(arr) = value.as_array() else {
			return Err(Error::Msg("SCIM group members must be a list.".into()));
		};
		if arr.iter().any(|item| !item.is_object()) {
			return Err(Error::Msg(
				"Every SCIM group member entry must be an object.".into(),
			));
		}
		target["members"] = value;
		return Ok(());
	}
	let Some(obj) = target.as_object_mut() else {
		return Err(Error::Msg("SCIM resource is not a JSON object.".into()));
	};
	let incoming: Vec<Value> = if let Some(arr) = value.as_array() {
		if arr.iter().any(|item| !item.is_object()) {
			return Err(Error::Msg(
				"Every SCIM group member entry must be an object.".into(),
			));
		}
		arr.clone()
	} else if value.is_object() {
		vec![value]
	} else if value.is_null() {
		vec![]
	} else {
		return Err(Error::Msg(
			"SCIM group member entry must be an object or list.".into(),
		));
	};
	let members = obj.entry("members").or_insert_with(|| json!([]));
	if let Some(list) = members.as_array_mut() {
		for item in incoming {
			let item_val = item.get("value").and_then(Value::as_str);
			let already = item_val.is_some_and(|v| {
				list
					.iter()
					.any(|existing| existing.get("value").and_then(Value::as_str) == Some(v))
			});
			if !already {
				list.push(item);
			}
		}
	}
	Ok(())
}

fn set_user_name_part(target: &mut Value, part: &str, value: &Value) -> Result<()> {
	let Some(text) = value.as_str() else {
		return Err(Error::Msg(format!("SCIM name.{part} must be a string.")));
	};
	let Some(obj) = target.as_object_mut() else {
		return Err(Error::Msg("SCIM resource is not a JSON object.".into()));
	};
	let name_entry = obj.entry("name").or_insert_with(|| json!({}));
	if !name_entry.is_object() {
		*name_entry = json!({});
	}
	name_entry[part] = json!(text);
	Ok(())
}

fn set_user_emails(target: &mut Value, value: Value) -> Result<()> {
	let Some(arr) = value.as_array() else {
		return Err(Error::Msg("SCIM emails must be a list.".into()));
	};
	if arr.iter().any(|item| !item.is_object()) {
		return Err(Error::Msg(
			"Every SCIM email entry must be an object.".into(),
		));
	}
	target["emails"] = value;
	Ok(())
}

fn set_filtered_user_email(target: &mut Value, path: &str, value: &Value) -> Result<()> {
	let Some(email) = value.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
		return Err(Error::Msg(
			"SCIM email value must be a non-empty string.".into(),
		));
	};
	let inner = path["emails[".len()..path.len() - "].value".len()].trim();
	let Some((attr, wanted_type)) = parse_eq_filter(inner) else {
		return Err(Error::Msg(format!("Unsupported SCIM patch on {path}.")));
	};
	if !attr.eq_ignore_ascii_case("type") {
		return Err(Error::Msg(format!("Unsupported SCIM patch on {path}.")));
	}
	let Some(obj) = target.as_object_mut() else {
		return Err(Error::Msg("SCIM resource is not a JSON object.".into()));
	};
	let emails = obj.entry("emails").or_insert_with(|| json!([]));
	if !emails.is_array() {
		*emails = json!([]);
	}
	if let Some(list) = emails.as_array_mut() {
		if let Some(existing) = list.iter_mut().find(|entry| {
			entry
				.get("type")
				.and_then(Value::as_str)
				.is_some_and(|t| t.eq_ignore_ascii_case(wanted_type))
		}) {
			existing["value"] = json!(email);
		} else {
			list.push(json!({"type": wanted_type, "value": email, "primary": list.is_empty()}));
		}
	}
	Ok(())
}

fn apply_patch(target: &mut Value, patch: &Value, kind: PatchTarget) -> Result<()> {
	let operations = patch
		.get("Operations")
		.and_then(|value| value.as_array())
		.ok_or_else(|| Error::Msg("SCIM patch requires Operations.".into()))?;
	if !target.is_object() {
		return Err(Error::Msg("SCIM resource is not a JSON object.".into()));
	}
	for operation in operations {
		let op = operation
			.get("op")
			.and_then(|value| value.as_str())
			.unwrap_or("")
			.to_ascii_lowercase();
		let path = operation
			.get("path")
			.and_then(|value| value.as_str())
			.unwrap_or("")
			.trim();
		let path_lower = path.to_ascii_lowercase();
		let value = operation.get("value").cloned().unwrap_or(Value::Null);
		match (op.as_str(), path_lower.as_str(), kind) {
			("replace" | "add", "", _) => {
				let Some(map) = value.as_object() else {
					return Err(Error::Msg(
						"SCIM patch without path requires an object value.".into(),
					));
				};
				for (key, val) in map {
					match (key.to_ascii_lowercase().as_str(), kind) {
						("active", PatchTarget::User) => {
							target["active"] = json!(coerce_bool(val)?);
						},
						("username", PatchTarget::User) => {
							let Some(text) = val.as_str() else {
								return Err(Error::Msg("SCIM userName must be a string.".into()));
							};
							target["userName"] = json!(text);
						},
						("displayname", _) => {
							let Some(text) = val.as_str() else {
								return Err(Error::Msg("SCIM displayName must be a string.".into()));
							};
							target["displayName"] = json!(text);
						},
						("externalid", _) => {
							let Some(text) = val.as_str() else {
								return Err(Error::Msg("SCIM externalId must be a string.".into()));
							};
							target["externalId"] = json!(text);
						},
						("emails", PatchTarget::User) => {
							set_user_emails(target, val.clone())?;
						},
						("name", PatchTarget::User) => {
							if !val.is_object() {
								return Err(Error::Msg("SCIM name must be an object.".into()));
							}
							target["name"] = val.clone();
						},
						("name.givenname", PatchTarget::User) => {
							set_user_name_part(target, "givenName", val)?;
						},
						("name.familyname", PatchTarget::User) => {
							set_user_name_part(target, "familyName", val)?;
						},
						("name.formatted", PatchTarget::User) => {
							set_user_name_part(target, "formatted", val)?;
						},
						("members", PatchTarget::Group) => {
							merge_group_members(target, val.clone(), op == "replace")?;
						},
						_ => {
							return Err(Error::Msg(format!(
								"Unsupported SCIM patch attribute {key}."
							)));
						},
					}
				}
			},
			("replace" | "add", "active", PatchTarget::User) => {
				target["active"] = json!(coerce_bool(&value)?);
			},
			("replace" | "add", "displayname", _) => {
				let Some(text) = value.as_str() else {
					return Err(Error::Msg("SCIM displayName must be a string.".into()));
				};
				target["displayName"] = json!(text);
			},
			("replace" | "add", "username", PatchTarget::User) => {
				let Some(text) = value.as_str() else {
					return Err(Error::Msg("SCIM userName must be a string.".into()));
				};
				target["userName"] = json!(text);
			},
			("replace" | "add", "externalid", _) => {
				let Some(text) = value.as_str() else {
					return Err(Error::Msg("SCIM externalId must be a string.".into()));
				};
				target["externalId"] = json!(text);
			},
			("replace" | "add", "emails", PatchTarget::User) => {
				set_user_emails(target, value)?;
			},
			("replace" | "add", filter_path, PatchTarget::User)
				if filter_path.starts_with("emails[") && filter_path.ends_with("].value") =>
			{
				set_filtered_user_email(target, path, &value)?;
			},
			("replace" | "add", "name", PatchTarget::User) => {
				if !value.is_object() {
					return Err(Error::Msg("SCIM name must be an object.".into()));
				}
				target["name"] = value;
			},
			("replace" | "add", "name.givenname", PatchTarget::User) => {
				set_user_name_part(target, "givenName", &value)?;
			},
			("replace" | "add", "name.familyname", PatchTarget::User) => {
				set_user_name_part(target, "familyName", &value)?;
			},
			("replace" | "add", "name.formatted", PatchTarget::User) => {
				set_user_name_part(target, "formatted", &value)?;
			},
			("replace", "members", PatchTarget::Group) => {
				merge_group_members(target, value, true)?;
			},
			("add", "members", PatchTarget::Group) => {
				merge_group_members(target, value, false)?;
			},
			("remove", "members", PatchTarget::Group) => {
				if let Some(to_remove) = value.as_array() {
					let ids: Vec<&str> = to_remove
						.iter()
						.filter_map(|item| item.get("value").and_then(Value::as_str))
						.collect();
					if let Some(list) = target.get_mut("members").and_then(Value::as_array_mut) {
						list.retain(|member| {
							member
								.get("value")
								.and_then(Value::as_str)
								.is_none_or(|v| !ids.contains(&v))
						});
					}
				} else if let Some(single) = value.as_object() {
					if let Some(wanted) = single.get("value").and_then(Value::as_str)
						&& let Some(list) = target.get_mut("members").and_then(Value::as_array_mut)
					{
						list.retain(|member| member.get("value").and_then(Value::as_str) != Some(wanted));
					}
				} else if value.is_null() {
					target["members"] = json!([]);
				} else {
					return Err(Error::Msg(
						"SCIM group member removal value must be an object, list or omitted.".into(),
					));
				}
			},
			("remove", filter_path, PatchTarget::Group)
				if filter_path.starts_with("members[") && filter_path.ends_with(']') =>
			{
				let inner = path["members[".len()..path.len() - 1].trim();
				let Some((attr, wanted)) = parse_eq_filter(inner) else {
					return Err(Error::Msg(format!(
						"Unsupported SCIM patch {op} on {path}."
					)));
				};
				if !attr.eq_ignore_ascii_case("value") {
					return Err(Error::Msg(format!(
						"Unsupported SCIM patch {op} on {path}."
					)));
				}
				if let Some(list) = target.get_mut("members").and_then(Value::as_array_mut) {
					list.retain(|member| member.get("value").and_then(Value::as_str) != Some(wanted));
				}
			},
			_ => {
				return Err(Error::Msg(format!(
					"Unsupported SCIM patch {op} on {path}."
				)));
			},
		}
	}
	Ok(())
}

pub fn service_provider_config() -> Value {
	json!({
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
		"patch": { "supported": true },
		"bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
		"filter": { "supported": true, "maxResults": 200 },
		"changePassword": { "supported": false },
		"sort": { "supported": false },
		"etag": { "supported": false },
		"authenticationSchemes": [{
			"type": "oauthbearertoken",
			"name": "Bearer",
			"description": "Bearer token configured on the portal."
		}]
	})
}

impl Store {
	pub fn load_scim_directory(&self) -> Result<Directory> {
		let mut users_stmt = self
			.conn
			.prepare("SELECT body FROM scim_users ORDER BY user_name")?;
		let users: Vec<Value> = users_stmt
			.query_map([], |row| row.get::<_, String>(0))?
			.filter_map(|r| r.ok())
			.filter_map(|s| serde_json::from_str(&s).ok())
			.collect();
		let mut groups_stmt = self
			.conn
			.prepare("SELECT body FROM scim_groups ORDER BY display_name")?;
		let groups: Vec<Value> = groups_stmt
			.query_map([], |row| row.get::<_, String>(0))?
			.filter_map(|r| r.ok())
			.filter_map(|s| serde_json::from_str(&s).ok())
			.collect();
		Ok(Directory { users, groups })
	}

	pub fn save_scim_directory(&self, directory: &Directory) -> Result<()> {
		let tx = self.conn.unchecked_transaction()?;
		let now = Utc::now().to_rfc3339();
		self.conn.execute("DELETE FROM scim_users", [])?;
		for user in &directory.users {
			let id = user.get("id").and_then(Value::as_str).unwrap_or("");
			let user_name = user.get("userName").and_then(Value::as_str).unwrap_or("");
			let active = user.get("active").and_then(Value::as_bool).unwrap_or(true);
			if id.is_empty() || user_name.is_empty() {
				continue;
			}
			self.conn.execute(
				"INSERT INTO scim_users (id, user_name, active, body, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
				params![id, user_name, active as i64, user.to_string(), now],
			)?;
		}
		self.conn.execute("DELETE FROM scim_groups", [])?;
		for group in &directory.groups {
			let id = group.get("id").and_then(Value::as_str).unwrap_or("");
			let display = group
				.get("displayName")
				.and_then(Value::as_str)
				.unwrap_or("");
			if id.is_empty() || display.is_empty() {
				continue;
			}
			self.conn.execute(
				"INSERT INTO scim_groups (id, display_name, body, updated_at) VALUES (?1, ?2, ?3, ?4)",
				params![id, display, group.to_string(), now],
			)?;
		}
		tx.commit()?;
		Ok(())
	}

	/// Propagate SCIM user deactivation/deletion immediately to portal_users and active sessions.
	pub fn sync_scim_user_lifecycle(&self, scim_user: &Value, deleted: bool) -> Result<usize> {
		let user_name = scim_user
			.get("userName")
			.and_then(Value::as_str)
			.unwrap_or("")
			.trim();
		let external_id = scim_user
			.get("externalId")
			.and_then(Value::as_str)
			.unwrap_or("")
			.trim();
		let scim_emails: Vec<&str> = scim_user
			.get("emails")
			.and_then(Value::as_array)
			.map(|items| {
				items
					.iter()
					.filter_map(|item| item.get("value").and_then(Value::as_str))
					.map(str::trim)
					.filter(|s| !s.is_empty())
					.collect()
			})
			.unwrap_or_default();
		let active = !deleted
			&& scim_user
				.get("active")
				.and_then(Value::as_bool)
				.unwrap_or(true);
		let mut affected = 0usize;
		let portal_users = self.portal_users()?;
		for user in portal_users {
			let matches_email = (!user_name.is_empty() && user.email.eq_ignore_ascii_case(user_name))
				|| (!user.email.is_empty()
					&& scim_emails
						.iter()
						.any(|mail| user.email.eq_ignore_ascii_case(mail)));
			let matches_sub = !external_id.is_empty() && user.subject == external_id;
			if !matches_email && !matches_sub {
				continue;
			}
			// Never allow SCIM provisioning to disable or revoke the local recovery administrator.
			if self
				.local_account(&user.subject)?
				.is_some_and(|a| a.recovery)
			{
				continue;
			}
			let should_disable = !active;
			if user.disabled != should_disable {
				self.set_user_disabled(&user.subject, should_disable, "scim-provisioning")?;
				affected += 1;
			} else if should_disable {
				let revoked = self.delete_sessions_for_subject(&user.subject)?;
				if revoked > 0 {
					let _ = self.append_audit(&AuditEvent::new(
						"access",
						"scim-provisioning",
						"",
						"",
						"",
						"allow",
						"SCIM revoked active sessions for disabled user.",
						json!({"subject": user.subject, "revokedSessions": revoked}),
					));
					affected += 1;
				}
			}
		}
		Ok(affected)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn user_and_group_lifecycle_for_entra_style_patch() {
		let mut directory = Directory::default();
		let user = directory
			.create_user(json!({"userName": "alex@example.gov.au", "displayName": "Alex"}))
			.unwrap();
		let id = user["id"].as_str().unwrap().to_string();
		let listed = directory.list_users(Some("userName eq \"alex@example.gov.au\""), 1, 10);
		assert_eq!(listed["totalResults"], 1);
		directory
			.patch_user(
				&id,
				&json!({"Operations": [{"op": "replace", "path": "active", "value": false}]}),
			)
			.unwrap();
		assert_eq!(directory.get_user(&id).unwrap()["active"], false);
		let group = directory
			.create_group(json!({"displayName": "magpie-auditors"}))
			.unwrap();
		let group_id = group["id"].as_str().unwrap();
		directory
			.patch_group(
				group_id,
				&json!({"Operations": [{"op": "add", "path": "members", "value": [{"value": id}]}]}),
			)
			.unwrap();
		assert_eq!(
			directory.get_group(group_id).unwrap()["members"][0]["value"],
			id
		);
		directory.delete_user(&id).unwrap();
		directory.delete_group(group_id).unwrap();
	}

	#[test]
	fn scim_enforces_validation_case_insensitive_uniqueness_and_entra_patches() {
		let mut directory = Directory::default();
		assert!(directory.create_user(json!("not-an-object")).is_err());
		assert!(directory.create_user(json!({"userName": "   "})).is_err());
		assert!(
			directory
				.create_group(json!({"displayName": "   "}))
				.is_err()
		);

		let user = directory
			.create_user(json!({
				"userName": "Alex.Nguyen@Example.gov.au",
				"externalId": "entra-oid-1",
				"displayName": "Alex"
			}))
			.unwrap();
		let id = user["id"].as_str().unwrap().to_string();

		// Duplicate userName is rejected case-insensitively.
		let dup = directory
			.create_user(json!({"userName": "alex.nguyen@example.gov.au"}))
			.unwrap_err();
		assert!(dup.to_string().contains("already exists"));

		// Filters match userName and externalId case-insensitively.
		assert_eq!(
			directory.list_users(Some("userName eq \"alex.nguyen@example.gov.au\""), 1, 10)["totalResults"],
			1
		);
		assert_eq!(
			directory.list_users(Some("externalId eq \"ENTRA-OID-1\""), 1, 10)["totalResults"],
			1
		);

		// Entra-style PATCH without path updates allowed attributes.
		directory
			.patch_user(
				&id,
				&json!({"Operations": [{"op": "Replace", "value": {"active": false, "displayName": "Alex N"}}]}),
			)
			.unwrap();
		assert_eq!(directory.get_user(&id).unwrap()["active"], false);
		assert_eq!(directory.get_user(&id).unwrap()["displayName"], "Alex N");

		// Group member deduplication and filtered single-member removal.
		let group = directory
			.create_group(json!({"displayName": "magpie-pilot"}))
			.unwrap();
		let gid = group["id"].as_str().unwrap().to_string();
		directory
			.patch_group(
				&gid,
				&json!({"Operations": [{"op": "add", "path": "members", "value": [{"value": id}, {"value": "u2"}]}]}),
			)
			.unwrap();
		directory
			.patch_group(
				&gid,
				&json!({"Operations": [{"op": "add", "path": "members", "value": [{"value": id}]}]}),
			)
			.unwrap();
		assert_eq!(
			directory.get_group(&gid).unwrap()["members"]
				.as_array()
				.unwrap()
				.len(),
			2
		);
		directory
			.patch_group(
				&gid,
				&json!({"Operations": [{"op": "remove", "path": format!("members[value eq \"{id}\"]")}]}),
			)
			.unwrap();
		let remaining = directory.get_group(&gid).unwrap()["members"]
			.as_array()
			.unwrap();
		assert_eq!(remaining.len(), 1);
		assert_eq!(remaining[0]["value"], "u2");
	}

	#[test]
	fn scim_patch_is_atomic_coerces_entra_bool_and_filters_groups() {
		let mut dir = Directory::default();
		let u1 = dir
			.create_user(json!({"userName": "one@example.gov.au", "displayName": "One"}))
			.unwrap();
		let u2 = dir
			.create_user(json!({"userName": "two@example.gov.au", "displayName": "Two"}))
			.unwrap();
		let id1 = u1["id"].as_str().unwrap().to_string();
		let _id2 = u2["id"].as_str().unwrap().to_string();

		// Failing 2nd op must not leave 1st op applied.
		let err = dir
			.patch_user(
				&id1,
				&json!({"Operations": [
					{"op": "replace", "path": "displayName", "value": "Changed"},
					{"op": "replace", "path": "userName", "value": "TWO@example.gov.au"}
				]}),
			)
			.unwrap_err();
		assert!(err.to_string().contains("already exists"));
		assert_eq!(dir.get_user(&id1).unwrap()["displayName"], "One");

		// Entra-style "False" string coerces to false boolean.
		let patched = dir
			.patch_user(
				&id1,
				&json!({"Operations": [{"op": "replace", "path": "active", "value": "False"}]}),
			)
			.unwrap();
		assert_eq!(patched["active"], false);

		// Invalid active type rejected.
		assert!(
			dir
				.patch_user(
					&id1,
					&json!({"Operations": [{"op": "replace", "path": "active", "value": 42}]}),
				)
				.is_err()
		);

		// Group filter matches displayName and externalId case-insensitively.
		dir
			.create_group(json!({"displayName": "AI Pilot", "externalId": "ext-pilot"}))
			.unwrap();
		dir
			.create_group(json!({"displayName": "AI Auditors", "externalId": "ext-audit"}))
			.unwrap();
		let by_name = dir.list_groups_filtered(Some("displayName eq \"ai pilot\""), 1, 500);
		assert_eq!(by_name["totalResults"], 1);
		assert_eq!(by_name["Resources"][0]["displayName"], "AI Pilot");
		let by_ext = dir.list_groups_filtered(Some("externalId eq \"EXT-AUDIT\""), 1, 50);
		assert_eq!(by_ext["totalResults"], 1);
		assert_eq!(by_ext["Resources"][0]["displayName"], "AI Auditors");
	}

	#[test]
	fn scim_group_member_remove_handles_single_object_and_case_insensitive_filter() {
		let mut dir = Directory::default();
		let group = dir
			.create_group(json!({
				"displayName": "Engineering",
				"members": [{"value": "u1"}, {"value": "u2"}, {"value": "u3"}]
			}))
			.unwrap();
		let gid = group["id"].as_str().unwrap().to_string();

		// Single-object remove must only remove u1, not clear the entire group.
		dir
			.patch_group(
				&gid,
				&json!({"Operations": [{"op": "remove", "path": "members", "value": {"value": "u1"}}]}),
			)
			.unwrap();
		let after_obj = dir.get_group(&gid).unwrap()["members"].as_array().unwrap();
		assert_eq!(after_obj.len(), 2);

		// Mixed-case path filter removes u2 and preserves u3.
		dir
			.patch_group(
				&gid,
				&json!({"Operations": [{"op": "remove", "path": "members[Value Eq 'u2']"}]}),
			)
			.unwrap();
		let after_filter = dir.get_group(&gid).unwrap()["members"].as_array().unwrap();
		assert_eq!(after_filter.len(), 1);
		assert_eq!(after_filter[0]["value"], "u3");

		// Non-object member entry is rejected cleanly.
		assert!(
			dir
				.patch_group(
					&gid,
					&json!({"Operations": [{"op": "add", "path": "members", "value": [123]}]}),
				)
				.is_err()
		);
		assert!(
			dir
				.create_group(json!({"displayName": "Bad Members", "members": ["not-an-object"]}))
				.is_err()
		);
	}

	#[test]
	fn scim_filters_support_parens_extra_spaces_case_insensitive_patch_and_protect_recovery() {
		let mut dir = Directory::default();
		let u = dir
			.create_user(json!({"userName": "casey@example.gov.au", "displayName": "Casey"}))
			.unwrap();
		let uid = u["id"].as_str().unwrap().to_string();
		assert_eq!(
			dir.list_users(
				Some(" ( userName   EQ   \"casey@example.gov.au\" ) "),
				1,
				10
			)["totalResults"],
			1
		);
		// RFC 7644 case-insensitive PATCH paths and pathless attributes.
		let patched = dir
			.patch_user(
				&uid,
				&json!({"Operations": [
					{"op": "Replace", "path": "Active", "value": false},
					{"op": "Replace", "path": "DisplayName", "value": "Casey Updated"},
					{"op": "Add", "value": {"ExternalId": "ext-99"}}
				]}),
			)
			.unwrap();
		assert_eq!(patched["active"], false);
		assert_eq!(patched["displayName"], "Casey Updated");
		assert_eq!(patched["externalId"], "ext-99");

		let g = dir
			.create_group(json!({"displayName": "Ops", "members": [{"value": "u1"}, {"value": "u2"}]}))
			.unwrap();
		let gid = g["id"].as_str().unwrap().to_string();
		dir
			.patch_group(
				&gid,
				&json!({"Operations": [{"op": "Remove", "path": "Members[VALUE   eq   \"u1\"]"}]}),
			)
			.unwrap();
		assert_eq!(
			dir.get_group(&gid).unwrap()["members"]
				.as_array()
				.unwrap()
				.len(),
			1
		);

		// SCIM deactivation must never disable or revoke sessions of the local recovery administrator.
		let store = Store::open_memory().unwrap();
		store
			.remember_portal_user(&crate::rbac::PortalUser {
				subject: "admin".into(),
				name: "Administrator".into(),
				email: "admin@local.invalid".into(),
				last_login: String::new(),
				disabled: false,
			})
			.unwrap();
		store
			.bootstrap_local_account(&crate::accounts::LocalAccount {
				subject: "admin".into(),
				login: "admin".into(),
				name: "Administrator".into(),
				email: "admin@local.invalid".into(),
				password_hash: "hash".into(),
				recovery: true,
			})
			.unwrap();
		store
			.put_session("sess-admin", "admin", "{}", "2099-01-01T00:00:00Z")
			.unwrap();
		let affected = store
			.sync_scim_user_lifecycle(
				&json!({"userName": "admin@local.invalid", "externalId": "admin", "active": false}),
				true,
			)
			.unwrap();
		assert_eq!(affected, 0);
		assert!(!store.portal_user("admin").unwrap().unwrap().disabled);
		assert!(store.get_session("sess-admin").unwrap().is_some());
	}

	#[test]
	fn scim_supports_entra_profile_patches_group_replace_and_email_array_revocation() {
		let mut dir = Directory::default();
		let u = dir
			.create_user(json!({
				"userName": "u12345@agency.gov.au",
				"emails": [{"type": "work", "value": "alex.nguyen@agency.gov.au", "primary": true}]
			}))
			.unwrap();
		let uid = u["id"].as_str().unwrap().to_string();
		let patched = dir
			.patch_user(
				&uid,
				&json!({"Operations": [
					{"op": "Replace", "path": "emails[type eq \"work\"].value", "value": "alex.new@agency.gov.au"},
					{"op": "Add", "path": "name.givenName", "value": "Alex"},
					{"op": "Replace", "value": {"name.familyName": "Nguyen", "active": false}}
				]}),
			)
			.unwrap();
		assert_eq!(patched["emails"][0]["value"], "alex.new@agency.gov.au");
		assert_eq!(patched["name"]["givenName"], "Alex");
		assert_eq!(patched["name"]["familyName"], "Nguyen");
		assert_eq!(patched["active"], false);

		// Group replace and pathless members patch.
		let g = dir
			.create_group(json!({"displayName": "Pilot", "members": [{"value": "u1"}]}))
			.unwrap();
		let gid = g["id"].as_str().unwrap().to_string();
		let replaced = dir
			.replace_group(
				&gid,
				json!({"displayName": "Pilot Enforced", "members": [{"value": "u2"}]}),
			)
			.unwrap();
		assert_eq!(replaced["displayName"], "Pilot Enforced");
		assert_eq!(replaced["members"][0]["value"], "u2");
		let pathless = dir
			.patch_group(
				&gid,
				&json!({"Operations": [{"op": "add", "value": {"members": [{"value": "u3"}]}}]}),
			)
			.unwrap();
		assert_eq!(pathless["members"].as_array().unwrap().len(), 2);

		// Deactivation matches portal user via SCIM emails[] when userName is a staff-ID UPN.
		let store = Store::open_memory().unwrap();
		store
			.remember_portal_user(&crate::rbac::PortalUser {
				subject: "pairwise-oidc-sub".into(),
				name: "Alex Nguyen".into(),
				email: "alex.new@agency.gov.au".into(),
				last_login: String::new(),
				disabled: false,
			})
			.unwrap();
		store
			.put_session(
				"sess-alex",
				"pairwise-oidc-sub",
				"{}",
				"2099-01-01T00:00:00Z",
			)
			.unwrap();
		let affected = store.sync_scim_user_lifecycle(&patched, false).unwrap();
		assert_eq!(affected, 1);
		assert!(
			store
				.portal_user("pairwise-oidc-sub")
				.unwrap()
				.unwrap()
				.disabled
		);
		assert!(store.get_session("sess-alex").unwrap().is_none());
	}
}
