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
		if body.get("active").is_none() {
			body["active"] = json!(true);
		}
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
		if body.get("active").is_none() {
			body["active"] = json!(true);
		}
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
		let user = self
			.users
			.iter_mut()
			.find(|user| user.get("id").and_then(|v| v.as_str()) == Some(id))
			.ok_or_else(|| Error::Msg("User not found.".into()))?;
		apply_patch(user, patch)?;
		Ok(user.clone())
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
		let id = crate::new_id();
		body["displayName"] = json!(display);
		body["id"] = json!(id);
		body["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:Group"]);
		if body.get("members").is_none() {
			body["members"] = json!([]);
		}
		self.groups.push(body.clone());
		Ok(body)
	}

	pub fn list_groups(&self, start_index: usize, count: usize) -> Value {
		let refs: Vec<&Value> = self.groups.iter().collect();
		page("Group", &refs, start_index, count)
	}

	pub fn get_group(&self, id: &str) -> Option<&Value> {
		self
			.groups
			.iter()
			.find(|group| group.get("id").and_then(|v| v.as_str()) == Some(id))
	}

	pub fn patch_group(&mut self, id: &str, patch: &Value) -> Result<Value> {
		let group = self
			.groups
			.iter_mut()
			.find(|group| group.get("id").and_then(|v| v.as_str()) == Some(id))
			.ok_or_else(|| Error::Msg("Group not found.".into()))?;
		apply_patch(group, patch)?;
		Ok(group.clone())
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

fn filter_matches(user: &Value, filter: Option<&str>) -> bool {
	let Some(filter) = filter else {
		return true;
	};
	let filter = filter.trim();
	let mut parts = filter.splitn(3, char::is_whitespace);
	let Some(attr) = parts.next() else {
		return false;
	};
	let Some(op) = parts.next() else {
		return false;
	};
	let Some(raw_val) = parts.next() else {
		return false;
	};
	if !op.eq_ignore_ascii_case("eq") {
		return false;
	}
	let wanted = raw_val.trim().trim_matches('"');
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

fn page(resource: &str, items: &[&Value], start_index: usize, count: usize) -> Value {
	let start = start_index.max(1);
	let slice_from = start - 1;
	let taken: Vec<&Value> = items
		.iter()
		.copied()
		.skip(slice_from)
		.take(count.max(1))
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

fn apply_patch(target: &mut Value, patch: &Value) -> Result<()> {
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
		let value = operation.get("value").cloned().unwrap_or(Value::Null);
		match (op.as_str(), path) {
			("replace" | "add", "") => {
				let Some(map) = value.as_object() else {
					return Err(Error::Msg(
						"SCIM patch without path requires an object value.".into(),
					));
				};
				for (key, val) in map {
					match key.as_str() {
						"active" | "displayName" | "userName" | "externalId" => {
							target[key] = val.clone();
						},
						_ => {
							return Err(Error::Msg(format!(
								"Unsupported SCIM patch attribute {key}."
							)));
						},
					}
				}
			},
			("replace" | "add", "active") => target["active"] = value,
			("replace" | "add", "displayName") => target["displayName"] = value,
			("replace" | "add", "userName") => target["userName"] = value,
			("replace" | "add", "externalId") => target["externalId"] = value,
			("replace", "members") => target["members"] = value,
			("add", "members") => {
				let Some(obj) = target.as_object_mut() else {
					return Err(Error::Msg("SCIM resource is not a JSON object.".into()));
				};
				let members = obj.entry("members").or_insert_with(|| json!([]));
				if let Some(list) = members.as_array_mut() {
					let incoming: Vec<Value> = if let Some(arr) = value.as_array() {
						arr.clone()
					} else if !value.is_null() {
						vec![value]
					} else {
						vec![]
					};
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
			},
			("remove", "members") => {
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
				} else {
					target["members"] = json!([]);
				}
			},
			("remove", path) if path.starts_with("members[") && path.ends_with(']') => {
				let inner = &path["members[".len()..path.len() - 1].trim();
				let Some(rest) = inner
					.strip_prefix("value eq ")
					.or_else(|| inner.strip_prefix("value EQ "))
				else {
					return Err(Error::Msg(format!(
						"Unsupported SCIM patch {op} on {path}."
					)));
				};
				let wanted = rest.trim().trim_matches('"');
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
		let active = !deleted
			&& scim_user
				.get("active")
				.and_then(Value::as_bool)
				.unwrap_or(true);
		let mut affected = 0usize;
		let portal_users = self.portal_users()?;
		for user in portal_users {
			let matches_email = !user_name.is_empty() && user.email.eq_ignore_ascii_case(user_name);
			let matches_sub = !external_id.is_empty() && user.subject == external_id;
			if !matches_email && !matches_sub {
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
}
