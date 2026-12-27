use super::*;
use magpie::accounts::{AccountLink, LocalAccount, password_problem};

pub(super) fn routes() -> Router<AppState> {
	Router::new()
		.route("/api/magpie/login-options", get(login_options))
		.route("/api/magpie/login", post(login_json))
		.route("/api/magpie/account", get(account))
		.route("/api/magpie/account/password", post(change_password))
		.route("/api/magpie/people", get(people))
		.route("/api/magpie/invitations", post(invite))
		.route("/api/magpie/password-reset", post(reset))
		.route("/api/magpie/links/{id}/revoke", post(revoke))
		.route("/api/magpie/accept-link", post(accept))
}
fn fail(status: StatusCode, message: &str) -> Response {
	(status, Json(json!({"error":message}))).into_response()
}
fn private(value: Value) -> Response {
	([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response()
}
#[allow(clippy::result_large_err)]
fn signed_in(state: &AppState, headers: &HeaderMap) -> Result<SessionRecord, Response> {
	session_from(state, headers)
		.map(|s| s.0)
		.map_err(|_| fail(StatusCode::UNAUTHORIZED, "Sign in to continue."))
}
fn normalized_origin(raw: &str) -> Option<(String, String, u16)> {
	let url = reqwest::Url::parse(raw.trim()).ok()?;
	if !matches!(url.scheme(), "http" | "https") {
		return None;
	}
	let host = url.host_str()?.to_ascii_lowercase();
	let port = url.port_or_known_default()?;
	Some((url.scheme().to_ascii_lowercase(), host, port))
}

fn same_origin_for(expected_raw: &str, headers: &HeaderMap) -> bool {
	for sfs in headers.get_all("sec-fetch-site") {
		let Ok(value) = sfs.to_str() else {
			return false;
		};
		if value.trim().eq_ignore_ascii_case("cross-site") {
			return false;
		}
	}
	let expected = normalized_origin(expected_raw);
	let origins: Vec<_> = headers.get_all(header::ORIGIN).iter().collect();
	if origins.len() > 1 {
		return false;
	}
	if let Some(origin) = origins.first() {
		let Ok(origin) = origin.to_str() else {
			return false;
		};
		return match (normalized_origin(origin), expected) {
			(Some(actual), Some(want)) => actual == want,
			_ => false,
		};
	}
	let referers: Vec<_> = headers.get_all(header::REFERER).iter().collect();
	if referers.len() > 1 {
		return false;
	}
	if let Some(referer) = referers.first() {
		let Ok(referer) = referer.to_str() else {
			return false;
		};
		return match (normalized_origin(referer), expected) {
			(Some(actual), Some(want)) => actual == want,
			_ => false,
		};
	}
	true
}

pub(super) fn same_origin(state: &AppState, headers: &HeaderMap) -> bool {
	let expected_raw = if state.inner.config.public_url.is_empty() {
		public_base(headers)
	} else {
		state.inner.config.public_url.clone()
	};
	same_origin_for(&expected_raw, headers)
}
#[allow(clippy::result_large_err)]
fn mutation_access(
	state: &AppState,
	headers: &HeaderMap,
	admin: bool,
) -> Result<SessionRecord, Response> {
	if !same_origin(state, headers) {
		return Err(fail(
			StatusCode::FORBIDDEN,
			"Cross-origin account changes are refused.",
		));
	}
	let session = signed_in(state, headers)?;
	if admin && !access::allows(state, &session, Permission::ManageAccess) {
		return Err(fail(
			StatusCode::FORBIDDEN,
			"Manage access permission is required.",
		));
	}
	Ok(session)
}
async fn account(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let session = match signed_in(&state, &headers) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let local = state
		.inner
		.store
		.lock()
		.expect("db")
		.local_account(&session.subject)
		.ok()
		.flatten()
		.is_some();
	private(
		json!({"name":session.name,"email":session.email,"local":local,"canManagePeople":access::allows(&state,&session,Permission::ManageAccess)}),
	)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PasswordChange {
	current_password: String,
	password: String,
	confirm_password: String,
}
async fn change_password(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(form): Json<PasswordChange>,
) -> Response {
	let session = match mutation_access(&state, &headers, false) {
		Ok(s) => s,
		Err(r) => return r,
	};
	if form.password != form.confirm_password {
		return fail(StatusCode::BAD_REQUEST, "The new passwords do not match.");
	}
	if let Some(reason) = password_problem(&form.password) {
		return fail(StatusCode::BAD_REQUEST, reason);
	}
	if state
		.inner
		.limiter
		.check(&session.subject, "account-password")
		.is_err()
	{
		return fail(
			StatusCode::TOO_MANY_REQUESTS,
			"Please wait a minute before trying again.",
		);
	}
	let account = state
		.inner
		.store
		.lock()
		.expect("db")
		.local_account(&session.subject)
		.ok()
		.flatten();
	let Some(account) = account else {
		return fail(
			StatusCode::BAD_REQUEST,
			"Your password is managed by your single sign-on provider.",
		);
	};
	let expected = account.password_hash.clone();
	let result = tokio::task::spawn_blocking(move || {
		if !magpie::accounts::verify(&form.current_password, &account.password_hash) {
			return Err(magpie::Error::Unauthorised);
		}
		identity::hash_password(&form.password)
	})
	.await;
	let Ok(Ok(hash)) = result else {
		return fail(
			StatusCode::BAD_REQUEST,
			"The current password is incorrect.",
		);
	};
	if state
		.inner
		.store
		.lock()
		.expect("db")
		.change_local_password(&session.subject, &expected, &hash)
		.is_err()
	{
		return fail(
			StatusCode::CONFLICT,
			"Password changed in another session. Sign in again.",
		);
	}
	let mut response = private(json!({"ok":true}));
	response.headers_mut().insert(
		header::SET_COOKIE,
		clear_session_cookie(state.inner.config.cookie_secure)
			.parse()
			.unwrap(),
	);
	response
}
async fn people(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let session = match signed_in(&state, &headers) {
		Ok(s) => s,
		Err(r) => return r,
	};
	if !access::allows(&state, &session, Permission::ManageAccess) {
		return fail(
			StatusCode::FORBIDDEN,
			"Manage access permission is required.",
		);
	}
	let store = state.inner.store.lock().expect("db");
	let users:Vec<_>=store.portal_users().unwrap_or_default().into_iter().map(|u|{
  let local=store.local_account(&u.subject).ok().flatten();
  json!({"subject":u.subject,"name":u.name,"email":u.email,"disabled":u.disabled,"lastLogin":u.last_login,"local":local.is_some(),"canReset":local.is_some_and(|a|!a.recovery)})
 }).collect();
	private(
		json!({"users":users,"groups":store.access_control().ok().flatten().map(|a|a.groups).unwrap_or_default(),"links":store.account_links().unwrap_or_default(),"currentSubject":session.subject}),
	)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
	email: String,
	name: String,
	groups: Vec<String>,
}
async fn invite(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(form): Json<Invite>,
) -> Response {
	let session = match mutation_access(&state, &headers, true) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let email = form.email.trim().to_lowercase();
	let name = form.name.trim();
	let mut email_parts = email.split('@');
	let local = email_parts.next().unwrap_or("");
	let domain = email_parts.next().unwrap_or("");
	let extra_at = email_parts.next().is_some();
	if email.len() > 254
		|| email.chars().any(|c| c.is_whitespace() || c.is_control())
		|| extra_at
		|| local.is_empty()
		|| domain.is_empty()
		|| !domain.contains('.')
		|| domain.starts_with('.')
		|| domain.ends_with('.')
		|| domain.contains("..")
		|| name.is_empty()
		|| name.len() > 100
		|| name.chars().any(char::is_control)
	{
		return fail(
			StatusCode::BAD_REQUEST,
			"Enter a name and a valid email address.",
		);
	}
	let store = state.inner.store.lock().expect("db");
	if store.local_login(&email).ok().flatten().is_some()
		|| store
			.portal_users()
			.unwrap_or_default()
			.iter()
			.any(|u| u.email.eq_ignore_ascii_case(&email))
	{
		return fail(
			StatusCode::CONFLICT,
			"This person already has an account. Manage them in People.",
		);
	}
	let Some(access) = store.access_control().ok().flatten() else {
		return fail(
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not load user groups.",
		);
	};
	let mut groups = Vec::new();
	for id in form.groups {
		if !access.groups.iter().any(|g| g.id == id) {
			return fail(
				StatusCode::BAD_REQUEST,
				"Select at least one existing user group.",
			);
		}
		if !groups.contains(&id) {
			groups.push(id);
		}
	}
	if groups.is_empty() {
		return fail(
			StatusCode::BAD_REQUEST,
			"Select at least one existing user group.",
		);
	}
	drop(store);
	issue(
		&state,
		&session,
		AccountLink {
			id: identity::start_pkce().state,
			kind: "invite".into(),
			subject: format!("local:{}", identity::start_pkce().state),
			email,
			name: name.into(),
			groups,
			expires_at: (Utc::now() + chrono::Duration::hours(24)).to_rfc3339(),
		},
	)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reset {
	subject: String,
}
async fn reset(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(form): Json<Reset>,
) -> Response {
	let session = match mutation_access(&state, &headers, true) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let store = state.inner.store.lock().expect("db");
	let Some(account) = store.local_account(&form.subject).ok().flatten() else {
		if store.portal_user(&form.subject).ok().flatten().is_none() {
			return fail(StatusCode::NOT_FOUND, "User not found.");
		}
		return fail(StatusCode::BAD_REQUEST, "This account uses single sign-on.");
	};
	if account.recovery {
		return fail(
			StatusCode::BAD_REQUEST,
			"Use My account to change the recovery administrator password.",
		);
	}
	if store
		.portal_user(&account.subject)
		.ok()
		.flatten()
		.is_some_and(|u| u.disabled)
	{
		return fail(
			StatusCode::BAD_REQUEST,
			"Enable the account before resetting its password.",
		);
	}
	drop(store);
	issue(
		&state,
		&session,
		AccountLink {
			id: identity::start_pkce().state,
			kind: "reset".into(),
			subject: account.subject,
			email: account.email,
			name: account.name,
			groups: vec![],
			expires_at: (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
		},
	)
}
fn issue(state: &AppState, session: &SessionRecord, link: AccountLink) -> Response {
	let token = identity::start_pkce().verifier;
	if state
		.inner
		.store
		.lock()
		.expect("db")
		.issue_account_link(&link, &token, session_actor(session))
		.is_err()
	{
		return fail(
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not create the account link.",
		);
	}
	// Relative URL avoids deriving a security-sensitive link from an untrusted Host header.
	let path = if link.kind == "invite" {
		"accept-invitation"
	} else {
		"reset-password"
	};
	private(
		json!({"link":format!("/ui/{path}#{token}"),"expiresAt":link.expires_at,"email":link.email}),
	)
}
async fn revoke(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	let session = match mutation_access(&state, &headers, true) {
		Ok(s) => s,
		Err(r) => return r,
	};
	match state
		.inner
		.store
		.lock()
		.expect("db")
		.revoke_account_link(&id, session_actor(&session))
	{
		Ok(()) => private(json!({"ok":true})),
		Err(magpie::Error::Msg(message)) => fail(StatusCode::NOT_FOUND, &message),
		Err(_) => fail(
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not revoke the link.",
		),
	}
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Accept {
	token: String,
	password: String,
	confirm_password: String,
}
async fn accept(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(form): Json<Accept>,
) -> Response {
	if !same_origin(&state, &headers) {
		return fail(
			StatusCode::FORBIDDEN,
			"Cross-origin account changes are refused.",
		);
	}
	if form.token.len() < 32 || form.token.len() > 128 {
		return fail(StatusCode::BAD_REQUEST, "This link is invalid or expired.");
	}
	if form.password != form.confirm_password {
		return fail(StatusCode::BAD_REQUEST, "The passwords do not match.");
	}
	if let Some(reason) = password_problem(&form.password) {
		return fail(StatusCode::BAD_REQUEST, reason);
	}
	if state.inner.limiter.check("all", "account-accept").is_err() {
		return fail(
			StatusCode::TOO_MANY_REQUESTS,
			"Please wait a minute before trying again.",
		);
	}
	let Ok(Ok(hash)) =
		tokio::task::spawn_blocking(move || identity::hash_password(&form.password)).await
	else {
		return fail(
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not set the password.",
		);
	};
	if state
		.inner
		.store
		.lock()
		.expect("db")
		.redeem_account_link(&form.token, &hash)
		.is_err()
	{
		return fail(
			StatusCode::BAD_REQUEST,
			"This link is invalid, expired, revoked or already used. Ask your administrator for a new link.",
		);
	}
	private(json!({"ok":true}))
}
pub(super) async fn local_login(state: AppState, headers: HeaderMap, form: GlassForm) -> Response {
	let login = form.username.trim().to_lowercase();
	if login.len() > 254
		|| state
			.inner
			.limiter
			.check("all", "account-login-global")
			.is_err()
	{
		return login_error(&state, "Too many attempts. Please wait a minute.");
	}
	let account = state
		.inner
		.store
		.lock()
		.expect("db")
		.local_login(&login)
		.ok()
		.flatten();
	if state
		.inner
		.limiter
		.check(
			if account.is_some() {
				&login
			} else {
				"unknown-account"
			},
			"account-login",
		)
		.is_err()
	{
		return login_error(&state, "Too many attempts. Please wait a minute.");
	}
	let dummy = state.inner.login_dummy_hash.clone();
	let password = form.password;
	let break_glass_enabled = state.inner.config.break_glass.enabled;
	let recovery_disabled = account
		.as_ref()
		.is_some_and(|a| a.recovery && !break_glass_enabled);
	let verified = tokio::task::spawn_blocking(move || {
		// Never oracle a disabled recovery account's password: run dummy bcrypt for
		// constant-time rejection and do not expose whether the password matched.
		if recovery_disabled {
			let _ = magpie::accounts::verify(&password, &dummy);
			return None;
		}
		let hash = account
			.as_ref()
			.map(|a| a.password_hash.as_str())
			.unwrap_or(&dummy);
		if magpie::accounts::verify(&password, hash) {
			account
		} else {
			None
		}
	})
	.await
	.ok()
	.flatten();
	let Some(account) = verified else {
		let audit_actor: String = login.chars().filter(|c| !c.is_control()).collect();
		let _ = record_audit(
			&state,
			"login",
			&audit_actor,
			"",
			"",
			"",
			"block",
			if recovery_disabled {
				"Disabled administrator recovery sign-in rejected."
			} else {
				"Local sign-in rejected."
			},
		);
		return login_error(
			&state,
			"The email or username and password were not recognised.",
		);
	};
	let claims = IdClaims {
		sub: account.subject.clone(),
		email: Some(account.email.clone()),
		name: Some(account.name.clone()),
		preferred_username: None,
		groups: vec![],
		roles: vec![],
		nonce: None,
		iss: "local".into(),
		aud: json!(state.inner.config.audience),
		exp: (Utc::now() + chrono::Duration::hours(1)).timestamp() as usize,
		events: json!({}),
	};
	finish_login(
		&state,
		&headers,
		&claims,
		account.recovery,
		Some(&account.password_hash),
	)
}
pub(super) fn bootstrap(store: &Store, config: &Config) -> magpie::Result<()> {
	if config.break_glass.enabled {
		store.bootstrap_local_account(&LocalAccount {
			subject: config.break_glass.username.clone(),
			login: config.break_glass.username.clone(),
			name: "Administrator".into(),
			email: format!("{}@local.invalid", config.break_glass.username),
			password_hash: config.break_glass.password_hash.clone(),
			recovery: true,
		})?;
	}
	Ok(())
}

async fn login_json(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(form): Json<GlassForm>,
) -> Response {
	if !same_origin(&state, &headers) {
		return fail(StatusCode::FORBIDDEN, "Cross-origin sign-in is refused.");
	}
	let response = local_login(state, headers, form).await;
	if !response.status().is_redirection() {
		return fail(
			StatusCode::UNAUTHORIZED,
			"The email or username and password were not recognised, or too many attempts were made. Try again shortly.",
		);
	}
	let mut out = private(json!({"ok":true}));
	for cookie in response.headers().get_all(header::SET_COOKIE) {
		out.headers_mut().append(header::SET_COOKIE, cookie.clone());
	}
	out
}

async fn login_options(State(state): State<AppState>) -> Response {
	private(json!({"sso":state.inner.config.oidc_enabled()}))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn normalized_origin_handles_ports_case_and_rejects_malformed() {
		assert_eq!(
			normalized_origin("HTTPS://Magpie.Example.Gov.Au:443/path"),
			normalized_origin("https://magpie.example.gov.au")
		);
		assert_eq!(
			normalized_origin("http://localhost:80/foo"),
			normalized_origin("http://localhost")
		);
		assert_ne!(
			normalized_origin("https://magpie.example.gov.au"),
			normalized_origin("http://magpie.example.gov.au")
		);
		assert!(normalized_origin("null").is_none());
		assert!(normalized_origin("javascript:alert(1)").is_none());
	}

	#[test]
	fn same_origin_rejects_duplicate_origin_referer_and_sec_fetch_site_headers() {
		let expected = "https://magpie.example.gov.au";

		let mut ok = HeaderMap::new();
		ok.insert(header::ORIGIN, expected.parse().unwrap());
		ok.insert("sec-fetch-site", "same-origin".parse().unwrap());
		assert!(same_origin_for(expected, &ok));

		let mut dup_origin = ok.clone();
		dup_origin.append(header::ORIGIN, "https://evil.example".parse().unwrap());
		assert!(!same_origin_for(expected, &dup_origin));

		let mut dup_sfs = ok.clone();
		dup_sfs.append("sec-fetch-site", "cross-site".parse().unwrap());
		assert!(!same_origin_for(expected, &dup_sfs));

		let mut dup_ref = HeaderMap::new();
		dup_ref.insert(
			header::REFERER,
			"https://magpie.example.gov.au/settings".parse().unwrap(),
		);
		dup_ref.append(
			header::REFERER,
			"https://evil.example/csrf".parse().unwrap(),
		);
		assert!(!same_origin_for(expected, &dup_ref));
	}
}
