use super::*;
use magpie::rbac::{ACTIONS, AccessControl, AccessRole, UserGroup};

pub(crate) fn allows(state: &AppState, session: &SessionRecord, permission: Permission) -> bool {
	if session.break_glass {
		return true;
	}
	state
		.inner
		.store
		.lock()
		.expect("db")
		.access_control()
		.ok()
		.flatten()
		.is_some_and(|access| access.allows(session, permission))
}

pub(crate) fn permissions(state: &AppState, session: &SessionRecord) -> Vec<Permission> {
	let access = state
		.inner
		.store
		.lock()
		.expect("db")
		.access_control()
		.ok()
		.flatten();
	ACTIONS
		.iter()
		.filter(|(p, _, _)| {
			session.break_glass || access.as_ref().is_some_and(|a| a.allows(session, *p))
		})
		.map(|(p, _, _)| *p)
		.collect()
}

pub(crate) fn role_names(state: &AppState, session: &SessionRecord) -> Vec<String> {
	state
		.inner
		.store
		.lock()
		.expect("db")
		.access_control()
		.ok()
		.flatten()
		.map(|access| {
			access
				.roles_for(session)
				.iter()
				.map(|r| r.name.clone())
				.collect()
		})
		.unwrap_or_default()
}

pub(crate) fn page_permission(path: &str) -> Permission {
	match path {
		"/dashboard" => Permission::ReadDashboard,
		"/controls" | "/policies" | "/dlp" | "/approvals" | "/australia" => Permission::ReadPolicies,
		"/audit" => Permission::ReadAudit,
		"/alerts" => Permission::ManageSettings,
		"/settings" => Permission::ReadSettings,
		"/access" => Permission::ManageAccess,
		_ => Permission::ReadCatalogue,
	}
}

fn checkbox(name: &str, label: &str, checked: bool, disabled: bool) -> String {
	format!(
		r#"<label class="choice"><input type="checkbox" name="{}" value="1" {} {}> {}</label>"#,
		ui::esc(name),
		if checked { "checked" } else { "" },
		if disabled { "disabled" } else { "" },
		ui::esc(label)
	)
}

pub(super) async fn access_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
	if let Err(response) = require(&state, &headers, Permission::ManageAccess) {
		return response;
	}
	let store = state.inner.store.lock().expect("db");
	let access = match store.access_control() {
		Ok(Some(access)) => access,
		_ => {
			return (
				StatusCode::INTERNAL_SERVER_ERROR,
				"Could not load access controls.",
			)
				.into_response();
		},
	};
	let users = store.portal_users().unwrap_or_default();
	drop(store);
	let can_enforce = require(&state, &headers, Permission::ChangeEnforcement).is_ok();
	let mut body = String::from(
		r#"<p>Roles grant individual actions. User groups assign those roles to people and identity-provider groups. A user receives the combined permissions of all matching groups. Unassigned users have no portal access.</p>
<p>Changes are audited and apply to the next action, including existing sessions. Identity-provider group changes are refreshed at the next sign-in. Disabling a user denies their next portal request.</p>
<p>The Owner role and local recovery administrator retain all actions. You cannot remove your own access-management permission. Anyone granted Manage users, groups and all role grants can grant any role.</p>
<h2>Roles</h2>"#,
	);
	for role in access.roles.iter().chain(std::iter::once(&AccessRole {
		id: String::new(),
		name: String::new(),
		permissions: vec![],
	})) {
		let new = role.id.is_empty();
		let owner = role.id == "owner";
		let key = ui::esc(if new { "new" } else { &role.id });
		body.push_str(&format!(r#"<details><summary>{}</summary><form method="post" action="/access/roles">
<label for="role-id-{key}">Role ID</label><input id="role-id-{key}" name="id" value="{}" required pattern="[a-z0-9-]+" maxlength="64" {}>
<label for="role-name-{key}">Role name</label><input id="role-name-{key}" name="name" value="{}" required maxlength="100" {}>
<fieldset><legend>Allowed actions</legend><div class="choices">"#,
			if new { "Create a role".into() } else { ui::esc(&role.name) }, ui::esc(&role.id), if new { "" } else { "readonly" }, ui::esc(&role.name), if owner { "readonly" } else { "" }));
		for (permission, id, label) in ACTIONS {
			body.push_str(&checkbox(
				&format!("permission.{id}"),
				label,
				role.permissions.contains(permission),
				owner,
			));
		}
		body.push_str("</div></fieldset>");
		if !owner {
			body.push_str("<button type=\"submit\" name=\"operation\" value=\"save\">Save role</button>");
			if !new {
				body.push_str(
					" <button type=\"submit\" name=\"operation\" value=\"delete\">Delete role</button>",
				);
			}
		} else {
			body.push_str("<p>The Owner role is reserved for full access and cannot be changed.</p>");
		}
		body.push_str("</form></details>");
	}
	body.push_str("<h2>User groups</h2><p>Select people who have signed in, or map the exact group IDs or app-role values supplied by your identity provider. Add the gateway key name for each person whose AI traffic should follow this group. Creating a group does not create login credentials.</p><p>Enforcement here applies only to this group. Follow organisation uses the default in Settings. Trial records what would happen and leaves traffic unchanged. Enforcing applies the configured actions to this group even when everyone else is still on a trial. If a person is in both an enforcing group and a trial group, enforcement wins. Switching one group back does not change the others.</p>");
	for group in access.groups.iter().chain(std::iter::once(&UserGroup {
		id: String::new(),
		name: String::new(),
		roles: vec![],
		members: vec![],
		identity_groups: vec![],
		traffic_names: vec![],
		enforcement: Default::default(),
	})) {
		let new = group.id.is_empty();
		let key = ui::esc(if new { "new" } else { &group.id });
		body.push_str(&format!(r#"<details><summary>{}</summary><form method="post" action="/access/groups">
<label for="group-id-{key}">Group ID</label><input id="group-id-{key}" name="id" value="{}" required pattern="[a-z0-9-]+" maxlength="64" {}>
<label for="group-name-{key}">Group name</label><input id="group-name-{key}" name="name" value="{}" required maxlength="100">
<fieldset><legend>Assigned roles</legend><div class="choices">"#,
			if new { "Create a user group".into() } else { ui::esc(&group.name) }, ui::esc(&group.id), if new { "" } else { "readonly" }, ui::esc(&group.name)));
		for role in &access.roles {
			body.push_str(&checkbox(
				&format!("role.{}", role.id),
				&role.name,
				group.roles.contains(&role.id),
				false,
			));
		}
		body.push_str(
			"</div></fieldset><fieldset><legend>People in this group</legend><div class=\"choices\">",
		);
		for user in &users {
			body.push_str(&checkbox(
				&format!("member.{}", user.subject),
				&format!("{} ({}) - {}", user.name, user.email, user.subject),
				group.members.contains(&user.subject),
				false,
			));
		}
		// Preserve members provisioned before a user has first signed in.
		for subject in group
			.members
			.iter()
			.filter(|id| !users.iter().any(|u| &u.subject == *id))
		{
			body.push_str(&checkbox(
				&format!("member.{subject}"),
				subject,
				true,
				false,
			));
		}
		body.push_str(&format!(r#"</div></fieldset><label for="idp-{key}">Identity-provider group IDs or app roles (one per line)</label><textarea id="idp-{key}" name="identity_groups" rows="3">{}</textarea>
<label for="keys-{key}">Gateway key names (one per line)</label><textarea id="keys-{key}" name="traffic_names" rows="3" aria-describedby="keys-help-{key}">{}</textarea>
<p id="keys-help-{key}">These are the names on virtual API keys. A key named justin matches this group, as does a member whose email starts with justin@.</p>
<label for="enforcement-{key}">Enforcement for this group</label>
<select id="enforcement-{key}" name="enforcement" {}>
<option value="follow" {}>Follow organisation</option>
<option value="log-only" {}>Trial: record only, leave traffic unchanged</option>
<option value="enforce" {}>Enforcing: apply actions to this group only</option>
</select>
<button type="submit" name="operation" value="save">Save group</button>"#,
			ui::esc(&group.identity_groups.join("\n")),
			ui::esc(&group.traffic_names.join("\n")),
			if can_enforce { "" } else { "disabled" },
			selected(group.enforcement == magpie::rbac::GroupEnforcement::Follow),
			selected(group.enforcement == magpie::rbac::GroupEnforcement::Observe),
			selected(group.enforcement == magpie::rbac::GroupEnforcement::Enforce),
		));
		if !new {
			body.push_str(
				" <button type=\"submit\" name=\"operation\" value=\"delete\">Delete group</button>",
			);
		}
		body.push_str("</form></details>");
	}
	body.push_str("<h2>Users</h2><p>People appear here after signing in. Membership uses the stable identity-provider user ID, rather than an editable email address. Assign them to a group above to grant access.</p>");
	let rows = users
		.iter()
		.map(|user| {
			vec![
				user.name.clone(),
				user.email.clone(),
				user.subject.clone(),
				user.last_login.clone(),
				if user.disabled {
					"Disabled".into()
				} else {
					"Enabled".into()
				},
			]
		})
		.collect::<Vec<_>>();
	body.push_str(&table(
		&["Name", "Email", "User ID", "Last sign-in", "Status"],
		&rows,
	));
	body.push_str(r#"<form method="post" action="/access/users"><label for="access-user">User</label><select id="access-user" name="subject">"#);
	for user in &users {
		body.push_str(&format!(
			"<option value=\"{}\">{} ({})</option>",
			ui::esc(&user.subject),
			ui::esc(&user.name),
			ui::esc(&user.email)
		));
	}
	body.push_str(r#"</select><button type="submit" name="disabled" value="true">Disable user</button> <button type="submit" name="disabled" value="false">Enable user</button></form>"#);
	page(&state, &headers, "/access", "Access control", body)
}

fn value<'a>(form: &'a HashMap<String, String>, key: &str) -> &'a str {
	form.get(key).map(|v| v.trim()).unwrap_or("")
}
fn checked(form: &HashMap<String, String>, prefix: &str) -> Vec<String> {
	let mut values = form
		.iter()
		.filter(|(_, v)| v.as_str() == "1")
		.filter_map(|(k, _)| k.strip_prefix(prefix).map(str::to_string))
		.collect::<Vec<_>>();
	values.sort();
	values.dedup();
	values
}

fn save(
	state: &AppState,
	session: &SessionRecord,
	update: impl FnOnce(&mut AccessControl) -> magpie::Result<()>,
) -> Response {
	let store = state.inner.store.lock().expect("db");
	let result = (|| -> magpie::Result<()> {
		let mut access = store
			.access_control()?
			.ok_or_else(|| magpie::Error::Msg("Access controls are unavailable.".into()))?;
		// Recheck under the write lock so a concurrent revocation takes effect.
		if !access.allows(session, Permission::ManageAccess) {
			return Err(magpie::Error::Forbidden);
		}
		update(&mut access)?;
		access.validate()?;
		if !access.allows(session, Permission::ManageAccess) {
			return Err(magpie::Error::Msg("This would remove your own access-management permission. Ask another access administrator to make that change.".into()));
		}
		store.set_access_control(&access, session_actor(session))
	})();
	match result {
		Ok(()) => Redirect::to("/access").into_response(),
		Err(magpie::Error::Forbidden) => (
			StatusCode::FORBIDDEN,
			"Your role cannot manage access controls.",
		)
			.into_response(),
		Err(magpie::Error::Msg(message)) => (StatusCode::BAD_REQUEST, message).into_response(),
		Err(_) => (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not update access controls.",
		)
			.into_response(),
	}
}

pub(super) async fn role_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<HashMap<String, String>>,
) -> Response {
	let session = match require(&state, &headers, Permission::ManageAccess) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let operation = value(&form, "operation");
	if !matches!(operation, "" | "save" | "delete") {
		return (StatusCode::BAD_REQUEST, "Choose save or delete.").into_response();
	}
	save(&state, &session, |access| {
		let id = value(&form, "id");
		if id == "owner" {
			return Err(magpie::Error::Msg(
				"The Owner role cannot be changed.".into(),
			));
		}
		let selected = checked(&form, "permission.");
		if selected
			.iter()
			.any(|id| !ACTIONS.iter().any(|(_, known, _)| id == known))
		{
			return Err(magpie::Error::Msg("Unknown action.".into()));
		}
		let existed = access.roles.iter().any(|role| role.id == id);
		if operation == "delete" && !existed {
			return Err(magpie::Error::Msg("Role not found.".into()));
		}
		access.roles.retain(|role| role.id != id);
		if operation != "delete" {
			access.roles.push(AccessRole {
				id: id.into(),
				name: value(&form, "name").into(),
				permissions: ACTIONS
					.iter()
					.filter(|(_, id, _)| selected.iter().any(|s| s == id))
					.map(|(p, _, _)| *p)
					.collect(),
			});
		}
		Ok(())
	})
}

pub(super) async fn group_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<HashMap<String, String>>,
) -> Response {
	let session = match require(&state, &headers, Permission::ManageAccess) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let operation = value(&form, "operation");
	if !matches!(operation, "" | "save" | "delete") {
		return (StatusCode::BAD_REQUEST, "Choose save or delete.").into_response();
	}
	save(&state, &session, |access| {
		let id = value(&form, "id");
		let previous = access.groups.iter().find(|group| group.id == id).cloned();
		if operation == "delete" && previous.is_none() {
			return Err(magpie::Error::Msg("Group not found.".into()));
		}
		access.groups.retain(|group| group.id != id);
		if operation != "delete" {
			let enforcement = match value(&form, "enforcement") {
				"" => previous
					.as_ref()
					.map(|group| group.enforcement)
					.unwrap_or_default(),
				raw if access.allows(&session, Permission::ChangeEnforcement) => raw.parse()?,
				_ => previous
					.as_ref()
					.map(|group| group.enforcement)
					.unwrap_or_default(),
			};
			let traffic_names = if form.contains_key("traffic_names") {
				magpie::rbac::traffic_names_from_lines(value(&form, "traffic_names"))?
			} else {
				previous
					.as_ref()
					.map(|group| group.traffic_names.clone())
					.unwrap_or_default()
			};
			let identity_groups = if form.contains_key("identity_groups") {
				let mut items: Vec<String> = Vec::new();
				for raw in value(&form, "identity_groups").lines() {
					let item = raw.trim();
					if !item.is_empty() && !items.iter().any(|existing| existing == item) {
						items.push(item.to_string());
					}
				}
				items
			} else {
				previous
					.as_ref()
					.map(|group| group.identity_groups.clone())
					.unwrap_or_default()
			};
			access.groups.push(UserGroup {
				id: id.into(),
				name: value(&form, "name").into(),
				roles: checked(&form, "role."),
				members: checked(&form, "member."),
				identity_groups,
				traffic_names,
				enforcement,
			});
		}
		Ok(())
	})
}

pub(super) async fn user_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<HashMap<String, String>>,
) -> Response {
	let session = match require(&state, &headers, Permission::ManageAccess) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let subject = value(&form, "subject");
	if subject == session.subject || subject == state.inner.config.break_glass.username {
		return (
			StatusCode::BAD_REQUEST,
			"You cannot disable yourself or the local recovery administrator.",
		)
			.into_response();
	}
	let disabled = match value(&form, "disabled") {
		"true" => true,
		"false" => false,
		_ => return StatusCode::BAD_REQUEST.into_response(),
	};
	let store = state.inner.store.lock().expect("db");
	if store
		.local_account(subject)
		.ok()
		.flatten()
		.is_some_and(|account| account.recovery)
	{
		return (
			StatusCode::BAD_REQUEST,
			"You cannot disable yourself or the local recovery administrator.",
		)
			.into_response();
	}
	if !store
		.access_control()
		.ok()
		.flatten()
		.is_some_and(|access| access.allows(&session, Permission::ManageAccess))
	{
		return (
			StatusCode::FORBIDDEN,
			"Your role cannot manage portal users.",
		)
			.into_response();
	}
	match store.set_user_disabled(subject, disabled, session_actor(&session)) {
		Ok(()) => Redirect::to("/access").into_response(),
		Err(magpie::Error::Msg(message)) => (StatusCode::BAD_REQUEST, message).into_response(),
		Err(_) => (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not update the user status.",
		)
			.into_response(),
	}
}

pub(super) fn enforcement_forms(state: &AppState, headers: &HeaderMap) -> String {
	let can_edit = require(state, headers, Permission::ChangeEnforcement).is_ok();
	let store = state.inner.store.lock().expect("db");
	let access = store.access_control().ok().flatten();
	let users = store.portal_users().unwrap_or_default();
	let recent = store
		.search_audit(&magpie::audit::AuditQuery {
			kind: Some("decision".into()),
			limit: 200,
			..magpie::audit::AuditQuery::default()
		})
		.unwrap_or_default();
	drop(store);
	let would_act = recent
		.iter()
		.filter(|event| {
			matches!(
				event
					.detail
					.get("wouldAction")
					.and_then(|value| value.as_str())
					.unwrap_or(""),
				"block" | "redact" | "mask" | "tokenise" | "require approval" | "requireApproval"
			)
		})
		.count();
	let readiness = if recent.is_empty() {
		"No gateway decisions are recorded yet. Send a synthetic example through a connected app, look at the audit result, then enforce one group. You can put that group back on trial immediately.".to_string()
	} else if would_act == 0 {
		format!(
			"The latest {} decisions have no findings that would block or change traffic. That can mean the trial has not seen sensitive text yet. Send a synthetic example, confirm the audit result, then enforce one group. Switching that group back does not change anyone else.",
			recent.len()
		)
	} else {
		format!(
			"The latest {} decisions include {} that would block or change traffic if those people were enforced. Review them in Audit and tune a noisy detector before you widen enforcement. Saving a group below changes only that group, and you can switch it back to trial on the next request.",
			recent.len(),
			would_act
		)
	};
	let Some(access) = access else {
		return "<p>Access controls are unavailable, so group enforcement cannot be shown.</p>".into();
	};
	let mut body = format!(
		r#"<h2>Enforce a group</h2>
<p>{readiness} <a href="/audit">Review decisions</a> · <a href="/ui/dlp-tuning">Tune a detector</a> · <a href="/access">Edit group membership</a></p>
<p>The organisation default above is the fallback. It is not the only switch. A group set to Enforcing applies actions to its members and gateway key names. Everyone else stays on their current setting.</p>"#
	);
	if access.groups.is_empty() {
		body.push_str("<p>No user groups yet. Create one in Access control and add the gateway key names for the people in the trial.</p>");
		return body;
	}
	for group in &access.groups {
		let names = if group.traffic_names.is_empty() {
			"None yet. Add the key names, or enforcement matches signed-in members by user ID, email or display name.".into()
		} else {
			ui::esc(&group.traffic_names.join(", "))
		};
		let who = if group.members.is_empty() {
			"No signed-in people selected.".into()
		} else {
			ui::esc(
				&group
					.members
					.iter()
					.map(|subject| {
						users
							.iter()
							.find(|user| &user.subject == subject)
							.map(|user| format!("{} ({})", user.name, user.email))
							.unwrap_or_else(|| subject.clone())
					})
					.collect::<Vec<_>>()
					.join(", "),
			)
		};
		let disabled = if can_edit { "" } else { "disabled" };
		body.push_str(&format!(
			r#"<section aria-labelledby="cohort-{id}"><h3 id="cohort-{id}">{name}</h3>
<p>{who} Gateway keys: {names}.</p>
<form method="post" action="/settings/group-enforcement">
<input type="hidden" name="group" value="{id_value}">
<label for="cohort-mode-{id}">Enforcement for {name}</label>
<select id="cohort-mode-{id}" name="enforcement" {disabled}>
<option value="follow" {follow}>Follow organisation</option>
<option value="log-only" {trial}>Trial: record only, leave traffic unchanged</option>
<option value="enforce" {enforce}>Enforcing: apply actions to this group only</option>
</select>
<label for="cohort-keys-{id}">Gateway key names (one per line)</label>
<textarea id="cohort-keys-{id}" name="traffic_names" rows="3" {disabled}>{keys}</textarea>
<p>Saving changes only {name}. Other groups and the organisation default stay as they are.</p>
<button type="submit" {disabled}>Save {name}</button>
</form></section>"#,
			id = ui::esc(&group.id),
			name = ui::esc(&group.name),
			who = who,
			names = names,
			id_value = ui::esc(&group.id),
			disabled = disabled,
			follow = selected(group.enforcement == magpie::rbac::GroupEnforcement::Follow),
			trial = selected(group.enforcement == magpie::rbac::GroupEnforcement::Observe),
			enforce = selected(group.enforcement == magpie::rbac::GroupEnforcement::Enforce),
			keys = ui::esc(&group.traffic_names.join("\n")),
		));
	}
	if !can_edit {
		body.push_str(
			"<p>Changing a group's enforcement requires the Change enforcement mode permission.</p>",
		);
	}
	body
}

pub(super) async fn group_enforcement_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<HashMap<String, String>>,
) -> Response {
	let session = match require(&state, &headers, Permission::ChangeEnforcement) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let id = value(&form, "group");
	let enforcement: magpie::rbac::GroupEnforcement = match value(&form, "enforcement").parse() {
		Ok(enforcement) => enforcement,
		Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
	};
	let traffic_names = if form.contains_key("traffic_names") {
		match magpie::rbac::traffic_names_from_lines(value(&form, "traffic_names")) {
			Ok(names) => Some(names),
			Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
		}
	} else {
		None
	};
	let store = state.inner.store.lock().expect("db");
	let result = (|| -> magpie::Result<()> {
		let mut access = store
			.access_control()?
			.ok_or_else(|| magpie::Error::Msg("Access controls are unavailable.".into()))?;
		if !access.allows(&session, Permission::ChangeEnforcement) {
			return Err(magpie::Error::Forbidden);
		}
		{
			let group = access
				.groups
				.iter_mut()
				.find(|group| group.id == id)
				.ok_or_else(|| magpie::Error::Msg("Choose a group that already exists.".into()))?;
			group.enforcement = enforcement;
			if let Some(names) = &traffic_names {
				group.traffic_names = names.clone();
			}
		}
		access.validate()?;
		store.set_access_control(&access, session_actor(&session))
	})();
	match result {
		Ok(()) => Redirect::to("/settings").into_response(),
		Err(magpie::Error::Forbidden) => (
			StatusCode::FORBIDDEN,
			"Your role cannot change enforcement mode.",
		)
			.into_response(),
		Err(magpie::Error::Msg(message)) => (StatusCode::BAD_REQUEST, message).into_response(),
		Err(_) => (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not update group enforcement.",
		)
			.into_response(),
	}
}
