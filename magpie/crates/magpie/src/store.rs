//! SQLite control-plane store. `POSTGRES_SCHEMA` is the same tables for an
//! operator who applies it themselves. This crate's queries run on SQLite,
//! including the triggers that reject audit updates and deletes. A
//! `postgres://` URL is refused by the portal rather than opened as a file.

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::{AuditEvent, AuditQuery};
use crate::change::{Revision, RevisionStatus};
use crate::{Error, Result};

pub const SQLITE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS documents (
  kind TEXT NOT NULL,
  id TEXT NOT NULL,
  body TEXT NOT NULL,
  revision INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS revisions (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL,
  before_json TEXT NOT NULL,
  after_json TEXT NOT NULL,
  status TEXT NOT NULL,
  approver TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  model TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL,
  detail TEXT NOT NULL,
  telemetry TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_events_at ON audit_events(at);
CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit events are immutable');
END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit events are immutable');
END;
CREATE TABLE IF NOT EXISTS portal_users (
  subject TEXT PRIMARY KEY,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_settings (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  absolute_expiry TEXT NOT NULL
);
"#;

pub const POSTGRES_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS documents (
  kind TEXT NOT NULL,
  id TEXT NOT NULL,
  body TEXT NOT NULL,
  revision INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS revisions (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL,
  before_json TEXT NOT NULL,
  after_json TEXT NOT NULL,
  status TEXT NOT NULL,
  approver TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  model TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL,
  detail TEXT NOT NULL,
  telemetry TEXT NOT NULL DEFAULT '{}'
);
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS telemetry TEXT NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS audit_events_at ON audit_events(at);
CREATE OR REPLACE FUNCTION magpie_audit_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit events are immutable';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
FOR EACH ROW EXECUTE FUNCTION magpie_audit_immutable();
DROP TRIGGER IF EXISTS audit_events_no_delete ON audit_events;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION magpie_audit_immutable();
CREATE TABLE IF NOT EXISTS portal_users (
  subject TEXT PRIMARY KEY,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_settings (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  absolute_expiry TEXT NOT NULL
);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
	pub kind: String,
	pub id: String,
	pub body: Value,
	pub revision: i64,
	pub updated_at: String,
	pub updated_by: String,
	pub active: bool,
}

pub struct Store {
	pub(crate) conn: Connection,
}

impl Store {
	pub fn open_memory() -> Result<Self> {
		let conn = Connection::open_in_memory()?;
		let store = Self { conn };
		store.migrate()?;
		Ok(store)
	}

	pub fn open_path(path: &str) -> Result<Self> {
		let conn = Connection::open(path)?;
		conn.execute_batch(
			"PRAGMA busy_timeout = 5000;
			 PRAGMA journal_mode = WAL;
			 PRAGMA synchronous = NORMAL;",
		)?;
		let store = Self { conn };
		store.migrate()?;
		Ok(store)
	}

	/// Open an existing SQLite database strictly read-only without creating a
	/// new file or running DDL migrations.
	pub fn open_read_only(path: &str) -> Result<Self> {
		let conn = Connection::open_with_flags(
			path,
			OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
		)?;
		conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
		Ok(Self { conn })
	}

	pub fn migrate(&self) -> Result<()> {
		self.conn.execute_batch(SQLITE_SCHEMA)?;
		// Databases created before telemetry columns gain them without rewriting audit rows.
		let has_telemetry: bool = self.conn.query_row(
			"SELECT COUNT(*) FROM pragma_table_info('audit_events') WHERE name='telemetry'",
			[],
			|r| r.get(0),
		)?;
		if !has_telemetry {
			self.conn.execute_batch(
				"ALTER TABLE audit_events ADD COLUMN telemetry TEXT NOT NULL DEFAULT '{}'",
			)?;
		}
		self.migrate_accounts()?;
		self.conn.execute_batch(crate::alerts::SCHEMA)?;
		self.conn.execute_batch(crate::pools::SCHEMA)?;
		self.conn.execute_batch(crate::scim::SCHEMA)?;
		self.conn.execute_batch(crate::sinks::SCHEMA)?;
		Ok(())
	}

	pub fn access_control(&self) -> Result<Option<crate::rbac::AccessControl>> {
		let mut statement = self
			.conn
			.prepare("SELECT value FROM runtime_settings WHERE name = 'access_control'")?;
		let mut rows = statement.query([])?;
		rows
			.next()?
			.map(|row| {
				let value: String = row.get(0)?;
				Ok(serde_json::from_str(&value)?)
			})
			.transpose()
	}

	pub fn set_access_control(&self, access: &crate::rbac::AccessControl, actor: &str) -> Result<()> {
		access.validate()?;
		let transaction = self.conn.unchecked_transaction()?;
		let before = self.access_control()?;
		self.conn.execute(
			"INSERT INTO runtime_settings (name, value) VALUES ('access_control', ?1)
			ON CONFLICT(name) DO UPDATE SET value = excluded.value",
			params![serde_json::to_string(access)?],
		)?;
		self.append_audit(&AuditEvent::new(
			"access",
			actor,
			"",
			"",
			"",
			"allow",
			"Roles or user groups updated.",
			serde_json::json!({"before": before, "after": access}),
		))?;
		transaction.commit()?;
		Ok(())
	}

	pub fn portal_users(&self) -> Result<Vec<crate::rbac::PortalUser>> {
		let mut statement = self
			.conn
			.prepare("SELECT body FROM portal_users ORDER BY subject")?;
		let mut rows = statement.query([])?;
		let mut users = vec![];
		while let Some(row) = rows.next()? {
			let body: String = row.get(0)?;
			users.push(serde_json::from_str(&body)?);
		}
		Ok(users)
	}

	pub fn portal_user(&self, subject: &str) -> Result<Option<crate::rbac::PortalUser>> {
		let mut statement = self
			.conn
			.prepare("SELECT body FROM portal_users WHERE subject = ?1")?;
		let mut rows = statement.query(params![subject])?;
		rows
			.next()?
			.map(|row| {
				let body: String = row.get(0)?;
				Ok(serde_json::from_str(&body)?)
			})
			.transpose()
	}

	pub fn remember_portal_user(&self, user: &crate::rbac::PortalUser) -> Result<()> {
		let mut user = user.clone();
		if let Some(existing) = self.portal_user(&user.subject)? {
			user.disabled = existing.disabled;
		}
		self.write_portal_user(&user)
	}

	fn write_portal_user(&self, user: &crate::rbac::PortalUser) -> Result<()> {
		self.conn.execute(
			"INSERT INTO portal_users (subject, body) VALUES (?1, ?2)
			ON CONFLICT(subject) DO UPDATE SET body = excluded.body",
			params![user.subject, serde_json::to_string(user)?],
		)?;
		Ok(())
	}

	pub fn set_user_disabled(&self, subject: &str, disabled: bool, actor: &str) -> Result<()> {
		let transaction = self.conn.unchecked_transaction()?;
		let mut user = self
			.portal_user(subject)?
			.ok_or_else(|| Error::Msg("No such user.".into()))?;
		user.disabled = disabled;
		self.write_portal_user(&user)?;
		if disabled {
			self.delete_sessions_for_subject(subject)?;
		}
		self.append_audit(&AuditEvent::new(
			"access",
			actor,
			"",
			"",
			"",
			"allow",
			if disabled {
				"Portal user disabled."
			} else {
				"Portal user enabled."
			},
			serde_json::json!({"subject": subject, "disabled": disabled}),
		))?;
		transaction.commit()?;
		Ok(())
	}

	/// Kept outside policy documents so imports and policy rollback cannot change it.
	pub fn guardrail_mode(&self) -> Result<Option<crate::guardrail::Mode>> {
		let mut statement = self
			.conn
			.prepare("SELECT value FROM runtime_settings WHERE name = 'guardrail_mode'")?;
		let mut rows = statement.query([])?;
		rows
			.next()?
			.map(|row| {
				let value: String = row.get(0)?;
				value.parse()
			})
			.transpose()
	}

	/// Commit the mode and its audit event together, or leave both unchanged.
	pub fn set_guardrail_mode(&self, mode: crate::guardrail::Mode, actor: &str) -> Result<()> {
		let transaction = self.conn.unchecked_transaction()?;
		let before = self.guardrail_mode()?;
		if before != Some(mode) {
			self.conn.execute(
				"INSERT INTO runtime_settings (name, value) VALUES ('guardrail_mode', ?1)
				 ON CONFLICT(name) DO UPDATE SET value = excluded.value",
				params![mode.as_str()],
			)?;
			self.append_audit(&AuditEvent::new(
				"settings",
				actor,
				"",
				"",
				"",
				"allow",
				&format!(
					"Guardrail mode changed from {} to {}.",
					before.map(|value| value.as_str()).unwrap_or("unset"),
					mode.as_str()
				),
				serde_json::json!({"before": before, "after": mode}),
			))?;
		}
		transaction.commit()?;
		Ok(())
	}

	pub fn put_document(&self, document: &Document) -> Result<()> {
		self.conn.execute(
			"INSERT INTO documents (kind, id, body, revision, updated_at, updated_by, active)
			 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
			 ON CONFLICT(kind, id) DO UPDATE SET
			 body = excluded.body,
			 revision = excluded.revision,
			 updated_at = excluded.updated_at,
			 updated_by = excluded.updated_by,
			 active = excluded.active",
			params![
				document.kind,
				document.id,
				document.body.to_string(),
				document.revision,
				document.updated_at,
				document.updated_by,
				document.active as i64
			],
		)?;
		Ok(())
	}

	/// Public discovery metadata, kept outside policy documents and their approval flow.
	pub fn model_catalog_cache(&self) -> Result<Option<Value>> {
		let mut statement = self
			.conn
			.prepare("SELECT value FROM runtime_settings WHERE name = 'model_catalog_cache'")?;
		let mut rows = statement.query([])?;
		match rows.next()? {
			Some(row) => Ok(Some(serde_json::from_str(&row.get::<_, String>(0)?)?)),
			None => Ok(None),
		}
	}
	pub fn set_model_catalog_cache(&self, value: &Value) -> Result<()> {
		self.conn.execute("INSERT INTO runtime_settings (name, value) VALUES ('model_catalog_cache', ?1) ON CONFLICT(name) DO UPDATE SET value = excluded.value", params![value.to_string()])?;
		Ok(())
	}

	pub fn get_document(&self, kind: &str, id: &str) -> Result<Option<Document>> {
		let mut statement = self.conn.prepare(
			"SELECT kind, id, body, revision, updated_at, updated_by, active FROM documents WHERE kind = ?1 AND id = ?2",
		)?;
		let mut rows = statement.query(params![kind, id])?;
		if let Some(row) = rows.next()? {
			Ok(Some(read_document(row)?))
		} else {
			Ok(None)
		}
	}

	pub fn list_documents(&self, kind: &str) -> Result<Vec<Document>> {
		let mut statement = self.conn.prepare(
			"SELECT kind, id, body, revision, updated_at, updated_by, active FROM documents WHERE kind = ?1 ORDER BY id",
		)?;
		let mut rows = statement.query(params![kind])?;
		let mut documents = Vec::new();
		while let Some(row) = rows.next()? {
			documents.push(read_document(row)?);
		}
		Ok(documents)
	}

	pub fn append_revision(&self, revision: &Revision) -> Result<()> {
		self.conn.execute(
			"INSERT INTO revisions (id, kind, doc_id, actor, created_at, before_json, after_json, status, approver)
			 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
			params![
				revision.id,
				revision.kind,
				revision.doc_id,
				revision.actor,
				revision.created_at.to_rfc3339(),
				revision.before.to_string(),
				revision.after.to_string(),
				status_name(revision.status),
				revision.approver,
			],
		)?;
		Ok(())
	}

	/// Keep revision status and the documents it activates consistent, including batch imports.
	pub fn save_changes(&self, changes: &[(Revision, Option<Document>)]) -> Result<()> {
		let transaction = self.conn.unchecked_transaction()?;
		for (revision, document) in changes {
			if self.get_revision(&revision.id)?.is_some() {
				self.update_revision(revision)?;
			} else {
				self.append_revision(revision)?;
			}
			if let Some(document) = document {
				self.put_document(document)?;
			}
		}
		transaction.commit()?;
		Ok(())
	}

	pub fn update_revision(&self, revision: &Revision) -> Result<()> {
		self.conn.execute(
			"UPDATE revisions SET status = ?1, approver = ?2, after_json = ?3 WHERE id = ?4",
			params![
				status_name(revision.status),
				revision.approver,
				revision.after.to_string(),
				revision.id
			],
		)?;
		Ok(())
	}

	pub fn list_revisions(&self, kind: &str, doc_id: &str) -> Result<Vec<Revision>> {
		let mut statement = self.conn.prepare(
			"SELECT id, kind, doc_id, actor, created_at, before_json, after_json, status, approver
			 FROM revisions WHERE kind = ?1 AND doc_id = ?2 ORDER BY created_at",
		)?;
		let mut rows = statement.query(params![kind, doc_id])?;
		let mut revisions = Vec::new();
		while let Some(row) = rows.next()? {
			revisions.push(read_revision(row)?);
		}
		Ok(revisions)
	}

	pub fn list_pending_revisions(&self) -> Result<Vec<Revision>> {
		let mut statement = self.conn.prepare(
			"SELECT id, kind, doc_id, actor, created_at, before_json, after_json, status, approver
			 FROM revisions WHERE status = 'pending' ORDER BY created_at",
		)?;
		let mut rows = statement.query([])?;
		let mut revisions = Vec::new();
		while let Some(row) = rows.next()? {
			revisions.push(read_revision(row)?);
		}
		Ok(revisions)
	}

	pub fn get_revision(&self, id: &str) -> Result<Option<Revision>> {
		let mut statement = self.conn.prepare(
			"SELECT id, kind, doc_id, actor, created_at, before_json, after_json, status, approver FROM revisions WHERE id = ?1",
		)?;
		let mut rows = statement.query(params![id])?;
		if let Some(row) = rows.next()? {
			Ok(Some(read_revision(row)?))
		} else {
			Ok(None)
		}
	}

	pub fn append_audit(&self, event: &AuditEvent) -> Result<()> {
		self.conn.execute(
			"INSERT INTO audit_events (id, at, kind, actor, agent_id, tool, model, decision, reason, detail, telemetry)
			 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
			params![
				event.id,
				event.at.to_rfc3339(),
				event.kind,
				event.actor,
				event.agent_id,
				event.tool,
				event.model,
				event.decision,
				event.reason,
				event.detail.to_string(),
				serde_json::to_string(&event.telemetry)?
			],
		)?;
		Ok(())
	}

	pub fn append_audit_batch(&self, events: &[AuditEvent]) -> Result<()> {
		if events.is_empty() {
			return Ok(());
		}
		let transaction = self.conn.unchecked_transaction()?;
		for event in events {
			self.append_audit(event)?;
		}
		transaction.commit()?;
		Ok(())
	}

	/// Audit events appended after the export cursor, oldest first, with each row's position.
	/// A new cursor starts at the newest event, so enabling export does not replay history.
	pub fn audit_export_batch(&self, limit: usize) -> Result<Vec<(i64, AuditEvent)>> {
		self.conn.execute(
			"INSERT OR IGNORE INTO runtime_settings VALUES ('audit_export_cursor', (SELECT COALESCE(MAX(rowid),0) FROM audit_events))",
			[],
		)?;
		let mut statement = self.conn.prepare(
			"SELECT id, at, kind, actor, agent_id, tool, model, decision, reason, detail, telemetry, rowid
			 FROM audit_events
			 WHERE rowid > (SELECT CAST(value AS INTEGER) FROM runtime_settings WHERE name='audit_export_cursor')
			 ORDER BY rowid LIMIT ?1",
		)?;
		let mut rows = statement.query([limit as i64])?;
		let mut events = Vec::new();
		while let Some(row) = rows.next()? {
			events.push((row.get(11)?, read_audit(row)?));
		}
		Ok(events)
	}

	pub fn advance_audit_export(&self, position: i64) -> Result<()> {
		self.conn.execute(
			"UPDATE runtime_settings SET value=?1 WHERE name='audit_export_cursor'",
			[position.to_string()],
		)?;
		Ok(())
	}

	pub fn search_audit(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
		let mut statement = self.conn.prepare(
			"SELECT id, at, kind, actor, agent_id, tool, model, decision, reason, detail, telemetry
			 FROM audit_events
			 WHERE (?1 IS NULL OR kind = ?1)
			   AND (?2 IS NULL OR agent_id = ?2)
			   AND (?3 IS NULL OR decision = ?3)
			 ORDER BY at DESC, rowid DESC",
		)?;
		let mut rows = statement.query(params![
			query.kind.as_deref(),
			query.agent_id.as_deref(),
			query.decision.as_deref(),
		])?;
		let mut events = Vec::new();
		let limit = if query.limit == 0 { 200 } else { query.limit };
		while let Some(row) = rows.next()? {
			let event = read_audit(row)?;
			if crate::audit::matches(&event, query) {
				events.push(event);
			}
			if events.len() >= limit {
				break;
			}
		}
		Ok(events)
	}

	pub fn prune_audit_before(&self, before: DateTime<Utc>) -> Result<usize> {
		// Retention deletes are a platform operation. The immutability trigger
		// blocks them on purpose. Operators export, then drop and recreate the
		// table in a maintenance window. This function reports how many rows
		// are older than the cutoff and does not delete them.
		let mut statement = self.conn.prepare("SELECT at FROM audit_events")?;
		let mut rows = statement.query([])?;
		let mut count = 0usize;
		while let Some(row) = rows.next()? {
			let at_str: String = row.get(0)?;
			if DateTime::parse_from_rfc3339(&at_str).is_ok_and(|dt| dt.with_timezone(&Utc) < before) {
				count += 1;
			}
		}
		Ok(count)
	}

	pub fn put_session(
		&self,
		id: &str,
		subject: &str,
		body: &str,
		absolute_expiry: &str,
	) -> Result<()> {
		self.conn.execute(
			"INSERT INTO sessions (id, subject, body, absolute_expiry) VALUES (?1, ?2, ?3, ?4)
			 ON CONFLICT(id) DO UPDATE SET subject = excluded.subject, body = excluded.body, absolute_expiry = excluded.absolute_expiry",
			params![id, subject, body, absolute_expiry],
		)?;
		Ok(())
	}

	pub fn get_session(&self, id: &str) -> Result<Option<String>> {
		let mut statement = self
			.conn
			.prepare("SELECT body FROM sessions WHERE id = ?1")?;
		let mut rows = statement.query(params![id])?;
		if let Some(row) = rows.next()? {
			Ok(Some(row.get(0)?))
		} else {
			Ok(None)
		}
	}

	pub fn delete_session(&self, id: &str) -> Result<()> {
		self
			.conn
			.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
		Ok(())
	}

	pub fn delete_sessions_for_subject(&self, subject: &str) -> Result<usize> {
		let count = self
			.conn
			.execute("DELETE FROM sessions WHERE subject = ?1", params![subject])?;
		Ok(count)
	}

	pub fn prune_expired_sessions(&self, now: DateTime<Utc>) -> Result<usize> {
		let mut statement = self
			.conn
			.prepare("SELECT id, absolute_expiry FROM sessions")?;
		let mut rows = statement.query([])?;
		let mut expired = Vec::new();
		while let Some(row) = rows.next()? {
			let id: String = row.get(0)?;
			let expiry: String = row.get(1)?;
			if DateTime::parse_from_rfc3339(&expiry).is_ok_and(|dt| dt.with_timezone(&Utc) < now) {
				expired.push(id);
			}
		}
		drop(rows);
		drop(statement);
		if expired.is_empty() {
			return Ok(0);
		}
		let tx = self.conn.unchecked_transaction()?;
		let mut deleted = 0;
		for id in expired {
			deleted += self
				.conn
				.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
		}
		tx.commit()?;
		Ok(deleted)
	}

	pub fn export_documents(&self) -> Result<Vec<Document>> {
		let mut statement = self.conn.prepare(
			"SELECT kind, id, body, revision, updated_at, updated_by, active FROM documents ORDER BY kind, id",
		)?;
		let mut rows = statement.query([])?;
		let mut documents = Vec::new();
		while let Some(row) = rows.next()? {
			documents.push(read_document(row)?);
		}
		Ok(documents)
	}

	pub fn scim_token_override(&self) -> Result<Option<String>> {
		let mut statement = self
			.conn
			.prepare("SELECT value FROM runtime_settings WHERE name = 'scim_token'")?;
		let mut rows = statement.query([])?;
		match rows.next()? {
			Some(row) => {
				let value: String = row.get(0)?;
				if value.is_empty() {
					Ok(None)
				} else {
					Ok(Some(value))
				}
			},
			None => Ok(None),
		}
	}

	pub fn set_scim_token_override(&self, token: &str, actor: &str) -> Result<()> {
		let tx = self.conn.unchecked_transaction()?;
		self.conn.execute(
			"INSERT INTO runtime_settings (name, value) VALUES ('scim_token', ?1)
			 ON CONFLICT(name) DO UPDATE SET value = excluded.value",
			params![token],
		)?;
		self.append_audit(&AuditEvent::new(
			"access",
			actor,
			"",
			"",
			"",
			"allow",
			"SCIM provisioning bearer token rotated.",
			serde_json::json!({"rotated": true}),
		))?;
		tx.commit()?;
		Ok(())
	}

	pub fn monthly_stats(
		&self,
		from: Option<DateTime<Utc>>,
		to: Option<DateTime<Utc>>,
	) -> Result<crate::evidence::MonthlyStats> {
		let mut statement = self.conn.prepare(
			"SELECT at, kind, decision, reason, detail
			 FROM audit_events ORDER BY at ASC",
		)?;
		let mut rows = statement.query([])?;
		let mut stats = crate::evidence::MonthlyStats::default();
		while let Some(row) = rows.next()? {
			let at_str: String = row.get(0)?;
			let at = DateTime::parse_from_rfc3339(&at_str)
				.map_err(|error| Error::Msg(error.to_string()))?
				.with_timezone(&Utc);
			if let Some(start) = from
				&& at < start
			{
				continue;
			}
			if let Some(end) = to
				&& at > end
			{
				continue;
			}
			let kind: String = row.get(1)?;
			let decision: String = row.get(2)?;
			let reason: String = row.get(3)?;
			match kind.as_str() {
				"decision" | "llm" | "mcp" | "pool" => {
					stats.requests += 1;
					let denied = matches!(decision.as_str(), "block" | "deny" | "reject");
					if denied {
						stats.blocks += 1;
					}
					let detail_str: String = row.get(4)?;
					let detail: Value = serde_json::from_str(&detail_str)?;
					if let Some(hits) = detail.get("hits").and_then(|v| v.as_array()) {
						stats.dlp_hits += hits.len() as u64;
					}
					if denied {
						let lower = reason.to_ascii_lowercase();
						if lower.contains("sovereign")
							|| lower.contains("australia")
							|| lower.contains("protected")
							|| reason.contains("SECRET")
						{
							stats.sovereign_denies += 1;
						}
					}
				},
				"policy" | "settings" | "access" | "account" | "alerts" | "sinks" | "gateway-config" => {
					stats.policy_changes += 1;
				},
				"subscription-pool" => {
					if !matches!(decision.as_str(), "forward" | "complete") {
						stats.policy_changes += 1;
					}
				},
				"approval" => {
					stats.approvals += 1;
				},
				"auth" | "login" => {
					stats.logins += 1;
				},
				_ => {
					if reason.to_ascii_lowercase().contains("login") {
						stats.logins += 1;
					}
				},
			}
		}
		Ok(stats)
	}
}

fn read_document(row: &rusqlite::Row<'_>) -> Result<Document> {
	let body: String = row.get(2)?;
	Ok(Document {
		kind: row.get(0)?,
		id: row.get(1)?,
		body: serde_json::from_str(&body)?,
		revision: row.get(3)?,
		updated_at: row.get(4)?,
		updated_by: row.get(5)?,
		active: row.get::<_, i64>(6)? == 1,
	})
}

fn read_revision(row: &rusqlite::Row<'_>) -> Result<Revision> {
	let before: String = row.get(5)?;
	let after: String = row.get(6)?;
	let created: String = row.get(4)?;
	let status: String = row.get(7)?;
	Ok(Revision {
		id: row.get(0)?,
		kind: row.get(1)?,
		doc_id: row.get(2)?,
		actor: row.get(3)?,
		created_at: DateTime::parse_from_rfc3339(&created)
			.map_err(|error| Error::Msg(error.to_string()))?
			.with_timezone(&Utc),
		before: serde_json::from_str(&before)?,
		after: serde_json::from_str(&after)?,
		status: parse_status(&status)?,
		approver: row.get(8)?,
	})
}

pub(crate) fn read_audit(row: &rusqlite::Row<'_>) -> Result<AuditEvent> {
	let at: String = row.get(1)?;
	let detail: String = row.get(9)?;
	let telemetry: String = row.get(10)?;
	Ok(AuditEvent {
		id: row.get(0)?,
		at: DateTime::parse_from_rfc3339(&at)
			.map_err(|error| Error::Msg(error.to_string()))?
			.with_timezone(&Utc),
		kind: row.get(2)?,
		actor: row.get(3)?,
		agent_id: row.get(4)?,
		tool: row.get(5)?,
		model: row.get(6)?,
		decision: row.get(7)?,
		reason: row.get(8)?,
		detail: serde_json::from_str(&detail)?,
		telemetry: serde_json::from_str(&telemetry)?,
	})
}

fn status_name(status: RevisionStatus) -> &'static str {
	match status {
		RevisionStatus::Pending => "pending",
		RevisionStatus::Active => "active",
		RevisionStatus::Rejected => "rejected",
		RevisionStatus::RolledBack => "rolledBack",
	}
}

fn parse_status(value: &str) -> Result<RevisionStatus> {
	match value {
		"pending" => Ok(RevisionStatus::Pending),
		"active" => Ok(RevisionStatus::Active),
		"rejected" => Ok(RevisionStatus::Rejected),
		"rolledBack" => Ok(RevisionStatus::RolledBack),
		other => Err(Error::Msg(format!("Unknown revision status {other}."))),
	}
}

pub fn postgres_placeholder_note() -> &'static str {
	"Postgres DDL is in POSTGRES_SCHEMA. Runtime queries in this build use SQLite. Deploy Postgres by running that schema and pointing a later adapter at it, or use the sqlite file on a volume for a single node."
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	#[test]
	fn revision_batches_roll_back_if_any_document_cannot_be_saved() {
		let store = Store::open_memory().unwrap();
		store.conn.execute_batch("CREATE TRIGGER reject_document BEFORE INSERT ON documents WHEN NEW.id = 'blocked' BEGIN SELECT RAISE(ABORT, 'unavailable'); END;").unwrap();
		let changes: Vec<_> = ["first", "blocked"]
			.into_iter()
			.map(|id| {
				let revision = crate::change::propose(
					"policy",
					id,
					"author",
					json!({}),
					json!({"cel":"false"}),
					false,
					Utc::now(),
				);
				let document = Document {
					kind: "policy".into(),
					id: id.into(),
					body: revision.after.clone(),
					revision: 1,
					updated_at: Utc::now().to_rfc3339(),
					updated_by: "author".into(),
					active: true,
				};
				(revision, Some(document))
			})
			.collect();
		assert!(store.save_changes(&changes).is_err());
		assert!(store.list_documents("policy").unwrap().is_empty());
		for (revision, _) in changes {
			assert!(store.get_revision(&revision.id).unwrap().is_none());
		}
	}

	#[test]
	fn guardrail_mode_and_audit_are_atomic() {
		use crate::guardrail::Mode;
		let store = Store::open_memory().unwrap();
		store
			.set_guardrail_mode(Mode::LogOnly, "deployment")
			.unwrap();
		store.conn.execute_batch("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'unavailable'); END;").unwrap();
		assert!(store.set_guardrail_mode(Mode::Enforce, "admin").is_err());
		assert_eq!(store.guardrail_mode().unwrap(), Some(Mode::LogOnly));
		let access = crate::rbac::AccessControl::defaults(&crate::identity::RoleMap::default());
		assert!(store.set_access_control(&access, "admin").is_err());
		assert!(store.access_control().unwrap().is_none());
	}

	#[test]
	fn documents_revisions_and_immutable_audit() {
		let store = Store::open_memory().unwrap();
		let document = Document {
			kind: "policy".into(),
			id: "rule-1".into(),
			body: json!({"action": "redact"}),
			revision: 1,
			updated_at: "2026-10-09T00:00:00Z".into(),
			updated_by: "alex".into(),
			active: true,
		};
		store.put_document(&document).unwrap();
		assert_eq!(
			store
				.get_document("policy", "rule-1")
				.unwrap()
				.unwrap()
				.body["action"],
			"redact"
		);
		let revision = crate::change::propose(
			"policy",
			"rule-1",
			"alex",
			json!({"action": "log"}),
			json!({"action": "redact"}),
			false,
			Utc::now(),
		);
		store.append_revision(&revision).unwrap();
		assert_eq!(store.list_revisions("policy", "rule-1").unwrap().len(), 1);
		let event = AuditEvent::new("login", "alex", "", "", "", "allow", "signed in", json!({}));
		store.append_audit(&event).unwrap();
		let update = store.conn.execute(
			"UPDATE audit_events SET reason = 'tampered' WHERE id = ?1",
			params![event.id],
		);
		assert!(update.is_err());
		let delete = store
			.conn
			.execute("DELETE FROM audit_events WHERE id = ?1", params![event.id]);
		assert!(delete.is_err());
		assert_eq!(
			store
				.search_audit(&AuditQuery {
					kind: Some("login".into()),
					limit: 10,
					..AuditQuery::default()
				})
				.unwrap()
				.len(),
			1
		);
	}

	#[test]
	fn audit_telemetry_survives_upgrade_and_export_resumes_after_the_cursor() {
		let path = std::env::temp_dir().join(format!("magpie-audit-{}.sqlite", crate::new_id()));
		let conn = rusqlite::Connection::open(&path).unwrap();
		conn.execute_batch(
			"CREATE TABLE audit_events (id TEXT PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL,
			 actor TEXT NOT NULL, agent_id TEXT NOT NULL, tool TEXT NOT NULL, model TEXT NOT NULL,
			 decision TEXT NOT NULL, reason TEXT NOT NULL, detail TEXT NOT NULL);
			 INSERT INTO audit_events VALUES ('old', '2026-01-01T00:00:00+00:00', 'login', 'a', '', '', '', 'allow', 'old', '{}');",
		)
		.unwrap();
		drop(conn);
		let store = Store::open_path(path.to_str().unwrap()).unwrap();
		let old = store.search_audit(&AuditQuery::default()).unwrap();
		assert_eq!(old[0].telemetry, crate::audit::Telemetry::default());
		assert!(store.audit_export_batch(10).unwrap().is_empty());
		let mut event = AuditEvent::new(
			"decision",
			"a",
			"agent",
			"",
			"m",
			"allow",
			"new",
			serde_json::json!({}),
		);
		event.telemetry.conversation_id = "session-1".into();
		store.append_audit(&event).unwrap();
		let batch = store.audit_export_batch(10).unwrap();
		assert_eq!(batch.len(), 1);
		assert_eq!(batch[0].1.telemetry.conversation_id, "session-1");
		store.advance_audit_export(batch[0].0).unwrap();
		assert!(store.audit_export_batch(10).unwrap().is_empty());
		drop(store);
		std::fs::remove_file(path).unwrap();
	}

	#[test]
	fn postgres_schema_covers_the_same_tables() {
		for table in [
			"documents",
			"revisions",
			"audit_events",
			"sessions",
			"runtime_settings",
		] {
			assert!(SQLITE_SCHEMA.contains(table));
			assert!(POSTGRES_SCHEMA.contains(table));
		}
		assert!(POSTGRES_SCHEMA.contains("audit events are immutable"));
		assert!(!postgres_placeholder_note().is_empty());
	}

	#[test]
	fn sessions_can_be_removed_for_back_channel_logout() {
		let store = Store::open_memory().unwrap();
		store
			.put_session("s1", "user-1", "{}", "2027-01-01T00:00:00Z")
			.unwrap();
		store
			.put_session("s2", "user-1", "{}", "2027-01-01T00:00:00Z")
			.unwrap();
		assert_eq!(store.delete_sessions_for_subject("user-1").unwrap(), 2);
		assert!(store.get_session("s1").unwrap().is_none());
	}

	#[test]
	fn monthly_stats_counts_sovereign_denies_only_on_denied_decisions() {
		let store = Store::open_memory().unwrap();
		// Allowed PROTECTED destination must not inflate sovereign_denies.
		store
			.append_audit(&AuditEvent::new(
				"decision",
				"alex@example.gov.au",
				"agent-1",
				"",
				"example-au",
				"allow",
				"PROTECTED destination is approved.",
				serde_json::json!({"hits": []}),
			))
			.unwrap();
		// OFFICIAL: Sensitive offshore block says "hosted in Australia".
		store
			.append_audit(&AuditEvent::new(
				"decision",
				"alex@example.gov.au",
				"agent-1",
				"",
				"example-us",
				"block",
				"OFFICIAL: Sensitive data must be hosted in Australia.",
				serde_json::json!({"hits": [{"kind": "marking"}]}),
			))
			.unwrap();
		// PSPF SECRET block counts as a sovereign/classification deny.
		store
			.append_audit(&AuditEvent::new(
				"decision",
				"alex@example.gov.au",
				"agent-1",
				"",
				"example-au",
				"block",
				"SECRET and TOP SECRET are not authorised for this gateway.",
				serde_json::json!({"hits": []}),
			))
			.unwrap();
		// Non-sovereign DLP secret block must NOT inflate sovereign_denies.
		store
			.append_audit(&AuditEvent::new(
				"decision",
				"alex@example.gov.au",
				"agent-1",
				"",
				"example-au",
				"block",
				"Blocked: AWS secret detected.",
				serde_json::json!({"hits": [{"kind": "aws-secret"}]}),
			))
			.unwrap();
		// Login event recorded with kind = "login".
		store
			.append_audit(&AuditEvent::new(
				"login",
				"alex@example.gov.au",
				"",
				"",
				"",
				"allow",
				"oidc sign-in",
				serde_json::json!({}),
			))
			.unwrap();
		let stats = store.monthly_stats(None, None).unwrap();
		assert_eq!(stats.requests, 4);
		assert_eq!(stats.blocks, 3);
		assert_eq!(stats.dlp_hits, 2);
		assert_eq!(stats.sovereign_denies, 2);
		assert_eq!(stats.logins, 1);
	}

	#[test]
	fn open_read_only_rejects_missing_file_without_creating_it() {
		let missing = std::env::temp_dir().join(format!("magpie-missing-{}.sqlite", crate::new_id()));
		assert!(Store::open_read_only(missing.to_str().unwrap()).is_err());
		assert!(!missing.exists());

		let existing = std::env::temp_dir().join(format!("magpie-ro-{}.sqlite", crate::new_id()));
		let writer = Store::open_path(existing.to_str().unwrap()).unwrap();
		writer
			.append_audit(&AuditEvent::new(
				"login",
				"alex@example.gov.au",
				"",
				"",
				"",
				"allow",
				"signed in",
				json!({}),
			))
			.unwrap();
		drop(writer);

		let reader = Store::open_read_only(existing.to_str().unwrap()).unwrap();
		assert_eq!(reader.monthly_stats(None, None).unwrap().logins, 1);
		drop(reader);
		let _ = std::fs::remove_file(&existing);
		let _ = std::fs::remove_file(format!("{}-wal", existing.display()));
		let _ = std::fs::remove_file(format!("{}-shm", existing.display()));
	}

	#[test]
	fn monthly_stats_counts_account_changes_and_applies_date_bounds() {
		let store = Store::open_memory().unwrap();
		let mut early = AuditEvent::new(
			"decision",
			"alex@example.gov.au",
			"agent-1",
			"",
			"example-au",
			"allow",
			"allowed",
			json!({"hits": [{"kind": "email"}]}),
		);
		early.at = DateTime::parse_from_rfc3339("2026-01-10T00:00:00Z")
			.unwrap()
			.with_timezone(&Utc);
		store.append_audit(&early).unwrap();

		let mut mid_account = AuditEvent::new(
			"account",
			"alex@example.gov.au",
			"",
			"",
			"codex",
			"allow",
			"linked personal subscription",
			json!({}),
		);
		mid_account.at = DateTime::parse_from_rfc3339("2026-02-15T12:00:00Z")
			.unwrap()
			.with_timezone(&Utc);
		store.append_audit(&mid_account).unwrap();

		let mut late_decision = AuditEvent::new(
			"decision",
			"alex@example.gov.au",
			"agent-1",
			"",
			"example-au",
			"block",
			"blocked",
			json!({"hits": [{"kind": "abn"}]}),
		);
		late_decision.at = DateTime::parse_from_rfc3339("2026-03-20T00:00:00Z")
			.unwrap()
			.with_timezone(&Utc);
		store.append_audit(&late_decision).unwrap();

		let from = DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")
			.unwrap()
			.with_timezone(&Utc);
		let to = DateTime::parse_from_rfc3339("2026-02-28T23:59:59Z")
			.unwrap()
			.with_timezone(&Utc);
		let feb = store.monthly_stats(Some(from), Some(to)).unwrap();
		assert_eq!(feb.requests, 0);
		assert_eq!(feb.blocks, 0);
		assert_eq!(feb.dlp_hits, 0);
		assert_eq!(feb.policy_changes, 1);

		let all = store.monthly_stats(None, None).unwrap();
		assert_eq!(all.requests, 2);
		assert_eq!(all.blocks, 1);
		assert_eq!(all.dlp_hits, 2);
		assert_eq!(all.policy_changes, 1);

		let filtered = store
			.search_audit(&AuditQuery {
				kind: Some("decision".into()),
				agent_id: Some("agent-1".into()),
				decision: Some("block".into()),
				actor: Some("ALEX".into()),
				..AuditQuery::default()
			})
			.unwrap();
		assert_eq!(filtered.len(), 1);
		assert_eq!(filtered[0].decision, "block");
	}

	#[test]
	fn append_audit_batch_is_atomic_and_expired_sessions_are_pruned() {
		let store = Store::open_memory().unwrap();
		let mut first = AuditEvent::new("telemetry", "a", "b", "", "", "log", "ok", json!({}));
		first.id = "dup-id".into();
		let mut second = AuditEvent::new("telemetry", "a", "b", "", "", "log", "ok", json!({}));
		second.id = "dup-id".into();
		// Duplicate ID in second event must roll back the first event too.
		assert!(store.append_audit_batch(&[first, second]).is_err());
		assert!(
			store
				.search_audit(&AuditQuery::default())
				.unwrap()
				.is_empty()
		);

		let now = DateTime::parse_from_rfc3339("2026-10-10T12:00:00Z")
			.unwrap()
			.with_timezone(&Utc);
		store
			.put_session("expired", "u1", "{}", "2026-10-10T11:59:59+00:00")
			.unwrap();
		store
			.put_session("active", "u2", "{}", "2026-10-10T12:00:01Z")
			.unwrap();
		assert_eq!(store.prune_expired_sessions(now).unwrap(), 1);
		assert!(store.get_session("expired").unwrap().is_none());
		assert!(store.get_session("active").unwrap().is_some());
	}

	#[test]
	fn subscription_pool_traffic_does_not_inflate_policy_changes_and_prune_handles_offsets() {
		let store = Store::open_memory().unwrap();
		// Subscription pool management event counts as a policy change; forward/complete traffic do not.
		store
			.append_audit(&AuditEvent::new(
				"subscription-pool",
				"admin",
				"",
				"",
				"",
				"allow",
				"Saved subscription pool.",
				json!({}),
			))
			.unwrap();
		for decision in ["forward", "complete"] {
			store
				.append_audit(&AuditEvent::new(
					"subscription-pool",
					"dev",
					"key-1",
					"",
					"claude-sonnet",
					decision,
					"Pool traffic event.",
					json!({}),
				))
				.unwrap();
		}
		let stats = store.monthly_stats(None, None).unwrap();
		assert_eq!(stats.policy_changes, 1);

		// Mixed RFC 3339 offsets (+11:00 vs Z) are compared by instant rather than raw string order.
		store
			.conn
			.execute(
				"INSERT INTO audit_events (id, at, kind, actor, agent_id, tool, model, decision, reason, detail, telemetry)
				 VALUES ('aedt-old', '2026-01-01T10:30:00+11:00', 'login', 'a', '', '', '', 'allow', 'ok', '{}', '{}')",
				[],
			)
			.unwrap();
		store
			.conn
			.execute(
				"INSERT INTO audit_events (id, at, kind, actor, agent_id, tool, model, decision, reason, detail, telemetry)
				 VALUES ('utc-exact', '2026-01-01T00:00:00Z', 'login', 'a', '', '', '', 'allow', 'ok', '{}', '{}')",
				[],
			)
			.unwrap();
		// 2026-01-01T10:30:00+11:00 == 2025-12-31T23:30:00Z (< cutoff), while 00:00:00Z == cutoff (not <).
		let cutoff = DateTime::parse_from_rfc3339("2026-01-01T00:00:00.500+00:00")
			.unwrap()
			.with_timezone(&Utc);
		assert_eq!(store.prune_audit_before(cutoff).unwrap(), 2);
		let earlier = DateTime::parse_from_rfc3339("2026-01-01T00:00:00+00:00")
			.unwrap()
			.with_timezone(&Utc);
		assert_eq!(store.prune_audit_before(earlier).unwrap(), 1);
	}
}
