//! Admin portal, SCIM and the guardrail webhook.
//!
//! Telemetry, Presidio and audit sinks stay off unless settings name an endpoint.

mod access;
mod accounts;
pub mod alerts;
mod australia;
mod control_centre;
mod controls;
mod enterprise;
mod ingest;
pub mod model_catalog;
mod native;
pub mod otlp;
mod pools;
pub mod siem;
mod tuning;
mod ui;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use magpie::approvals::{Approval, ApprovalStatus, ItemKind};
use magpie::audit::{AuditEvent, AuditQuery};
use magpie::dlp::{self, DlpRule};
use magpie::guardrail::{
	self, Inspect, McpCheckRequest, Phase, PolicySet, PromptWebhook, ResponseWebhook, WebhookMessage,
};
use magpie::identity::{
	self, BreakGlassConfig, IdClaims, OidcProviderKind, Permission, RoleMap, SessionCodec,
	SessionRecord, issuer_for, roles_from_groups, start_pkce, verify_hs256,
};
use magpie::presidio::{self, PresidioEntity};
use magpie::register::{self, UseCase};
use magpie::safety::{ArgumentRule, KillSwitch, RateLimiter, ToolLimit};
use magpie::scim::{self, Directory};
use magpie::store::{Document, Store};
use serde::Deserialize;
use serde_json::{Value, json};

pub struct Config {
	/// Private, trusted Agentgateway admin endpoint. Empty disables the native console.
	pub gateway_admin_url: String,
	pub gateway_ui_dir: String,
	/// Initial mode only; the portal persists subsequent administrator choices.
	pub guardrail_mode: guardrail::Mode,
	pub database_path: String,
	pub cookie_secure: bool,
	pub demo: bool,
	pub seed_examples: bool,
	pub mock_idp: bool,
	pub oidc_kind: OidcProviderKind,
	/// Empty with an empty `client_id` turns single sign-on off.
	pub issuer: String,
	pub client_id: String,
	/// Confidential clients send this to the token endpoint. Empty for PKCE-only public clients.
	pub client_secret: String,
	pub audience: String,
	/// External base URL, for example `https://magpie.example.com.au`. Empty means use the Host header.
	pub public_url: String,
	pub role_map: RoleMap,
	/// When set, the proxy must send it as `x-magpie-webhook-token` on guardrail and MCP check calls.
	pub webhook_token: String,
	/// Bearer token agents send to the OTLP receiver. Empty turns the receiver off.
	pub otlp_token: String,
	/// Models the deployment routes to, as (name, region). Each gets a provider
	/// record and an approval on first start, so day-one traffic is not denied.
	pub bootstrap_models: Vec<(String, String)>,
	/// Destinations allowed for PROTECTED and above. The settings form does not
	/// edit this list, so the deployment supplies it.
	pub bootstrap_protected: Vec<String>,
	/// Business owner recorded on those approvals.
	pub bootstrap_owner: String,
	pub hmac_secret: String,
	pub session_secret: String,
	pub scim_token: String,
	pub break_glass: BreakGlassConfig,
	pub idle: Duration,
	pub absolute: Duration,
	pub listen: String,
}

struct PendingLogin {
	challenge: String,
	verifier: String,
	nonce: String,
	expires_at: chrono::DateTime<Utc>,
}

#[derive(Clone, Deserialize)]
struct Discovery {
	issuer: String,
	authorization_endpoint: String,
	token_endpoint: String,
	jwks_uri: String,
}

#[derive(Clone)]
struct Provider {
	discovery: Discovery,
	jwks: identity::JwkSet,
}

struct IssuedCode {
	challenge: String,
	claims: IdClaims,
}

struct Inner {
	model_catalog: model_catalog::Catalog,
	login_dummy_hash: String,
	gateway_client: reqwest::Client,
	gateway_write: tokio::sync::Mutex<()>,
	store: Mutex<Store>,
	codec: SessionCodec,
	pending: Mutex<HashMap<String, PendingLogin>>,
	codes: Mutex<HashMap<String, IssuedCode>>,
	provider: Mutex<Option<Provider>>,
	directory: Mutex<Directory>,
	limiter: RateLimiter,
	config: Config,
}

#[derive(Clone)]
pub struct AppState {
	inner: Arc<Inner>,
}

pub fn state(config: Config) -> magpie::Result<AppState> {
	if config.database_path.starts_with("postgres://")
		|| config.database_path.starts_with("postgresql://")
	{
		return Err(magpie::Error::Msg(
			magpie::store::postgres_placeholder_note().into(),
		));
	}
	let store = if config.database_path == ":memory:" {
		Store::open_memory()?
	} else {
		Store::open_path(&config.database_path)?
	};
	if config.seed_examples {
		seed(&store)?;
	}
	bootstrap(
		&store,
		&config.bootstrap_models,
		&config.bootstrap_owner,
		&config.bootstrap_protected,
	)?;
	if store.access_control()?.is_none() {
		store.set_access_control(
			&magpie::rbac::AccessControl::defaults(&config.role_map),
			"deployment",
		)?;
	}
	if store.guardrail_mode()?.is_none() {
		store.set_guardrail_mode(config.guardrail_mode, "deployment")?;
	}
	// New releases can add actions; the recovery Owner retains every action.
	if let Some(mut access) = store.access_control()?
		&& let Some(owner) = access.roles.iter_mut().find(|r| r.id == "owner")
	{
		let mut changed = false;
		for (permission, _, _) in magpie::rbac::ACTIONS {
			if !owner.permissions.contains(permission) {
				owner.permissions.push(*permission);
				changed = true;
			}
		}
		if changed {
			store.set_access_control(&access, "upgrade")?;
		}
	}
	accounts::bootstrap(&store, &config)?;
	let model_catalog = model_catalog::Catalog::load(&store)?;
	let directory = store.load_scim_directory().unwrap_or_default();
	let login_dummy_hash = identity::hash_password(&identity::start_pkce().verifier)?;
	let codec = SessionCodec::new(config.session_secret.clone(), config.idle, config.absolute);
	Ok(AppState {
		inner: Arc::new(Inner {
			model_catalog,
			login_dummy_hash,
			gateway_client: reqwest::Client::builder()
				.redirect(reqwest::redirect::Policy::none())
				.connect_timeout(Duration::from_secs(5))
				.build()
				.expect("gateway client"),
			gateway_write: tokio::sync::Mutex::new(()),
			store: Mutex::new(store),
			codec,
			pending: Mutex::new(HashMap::new()),
			codes: Mutex::new(HashMap::new()),
			provider: Mutex::new(None),
			directory: Mutex::new(directory),
			limiter: RateLimiter::new(vec![
				ToolLimit {
					tool: "example_search".into(),
					max_calls: 30,
					window_seconds: 60,
				},
				ToolLimit {
					tool: "account-login".into(),
					max_calls: 12,
					window_seconds: 60,
				},
				ToolLimit {
					tool: "account-login-global".into(),
					max_calls: 120,
					window_seconds: 60,
				},
				ToolLimit {
					tool: "account-password".into(),
					max_calls: 10,
					window_seconds: 60,
				},
				ToolLimit {
					tool: "account-accept".into(),
					max_calls: 30,
					window_seconds: 60,
				},
			]),
			config,
		}),
	})
}

pub fn router(state: AppState) -> Router {
	let webhooks = Router::new()
		.route("/guardrails/request", post(guard_request))
		.route("/guardrails/response", post(guard_response))
		.route("/mcp/check", post(mcp_check))
		.route_layer(axum::middleware::from_fn_with_state(
			state.clone(),
			webhook_auth,
		));
	Router::new()
		.merge(webhooks)
		.merge(native::routes())
		.merge(accounts::routes())
		.merge(pools::routes())
		.merge(ingest::routes())
		.merge(control_centre::routes())
		.merge(enterprise::routes())
		.merge(siem::routes())
		.route(
			"/api/magpie/model-catalog",
			get(model_catalog::get).post(model_catalog::sync),
		)
		.route("/", get(native::home))
		.route("/healthz", get(health))
		.route("/login", get(login))
		.route("/api/auth/start", get(auth_start))
		.route("/api/auth/callback", get(auth_callback))
		.route("/api/auth/logout", post(logout))
		.route("/api/auth/backchannel", post(backchannel))
		.route("/api/auth/break-glass", post(break_glass_login))
		.route("/api/auth/saml", post(saml))
		.route(
			"/mock-idp/authorize",
			get(mock_authorize).post(mock_continue),
		)
		.route("/mock-idp/token", post(mock_token))
		.route(
			"/mock-idp/.well-known/openid-configuration",
			get(mock_discovery),
		)
		.route("/access", get(access::access_page))
		.route("/access/roles", post(access::role_post))
		.route("/access/groups", post(access::group_post))
		.route("/access/users", post(access::user_post))
		.route("/dashboard", get(dashboard))
		.route("/agents", get(agents_page))
		.route("/catalogue", get(catalogue_page))
		.route("/providers", get(providers_page))
		.route("/policies", get(policies_page).post(policies_post))
		.route("/dlp", get(dlp_page).post(dlp_post))
		.route("/dlp/rules", post(dlp_rule_post))
		.route("/australia", get(australia::overview))
		.route("/controls", get(controls::overview))
		.route("/api/magpie/dlp", get(tuning::get))
		.route("/api/magpie/dlp/preview", post(tuning::preview))
		.route("/api/magpie/dlp/save", post(tuning::save))
		.route("/alerts", get(alerts::page_get).post(alerts::post))
		.route("/audit", get(audit_page))
		.route("/audit.csv", get(audit_csv))
		.route("/approvals", get(approvals_page).post(approvals_post))
		.route("/approvals/{id}/approve", post(approve))
		.route("/revisions/{id}/approve", post(approve_revision))
		.route("/revisions/{id}/rollback", post(rollback_revision))
		.route("/settings", get(settings_page).post(settings_post))
		.route(
			"/settings/guardrail-mode",
			get(guardrail_mode_get).post(guardrail_mode_post),
		)
		.route(
			"/settings/group-enforcement",
			post(access::group_enforcement_post),
		)
		.route("/use-cases.csv", get(use_cases_csv).post(use_cases_import))
		.route("/api/export", get(export_docs))
		.route("/api/import", post(import_docs))
		.route("/scim/v2/ServiceProviderConfig", get(scim_config))
		.route(
			"/scim/v2/Users",
			get(scim_list_users).post(scim_create_user),
		)
		.route(
			"/scim/v2/Users/{id}",
			get(scim_get_user)
				.put(scim_replace_user)
				.patch(scim_patch_user)
				.delete(scim_delete_user),
		)
		.route(
			"/scim/v2/Groups",
			get(scim_list_groups).post(scim_create_group),
		)
		.route(
			"/scim/v2/Groups/{id}",
			get(scim_get_group)
				.put(scim_replace_group)
				.patch(scim_patch_group)
				.delete(scim_delete_group),
		)
		.layer(axum::middleware::from_fn_with_state(
			state.clone(),
			browser_security,
		))
		.with_state(state)
}

async fn browser_security(
	State(state): State<AppState>,
	request: axum::extract::Request,
	next: axum::middleware::Next,
) -> Response {
	let unsafe_method = !matches!(
		*request.method(),
		axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
	);
	if unsafe_method
		&& (read_cookie(request.headers(), "magpie_session").is_some()
			|| request.uri().path() == "/api/auth/break-glass")
		&& !accounts::same_origin(&state, request.headers())
	{
		return (
			StatusCode::FORBIDDEN,
			"Cross-origin account and governance changes are refused.",
		)
			.into_response();
	}
	let path = request.uri().path().to_string();
	let mut response = next.run(request).await;
	// Keep the Origin header on same-origin form posts for CSRF validation,
	// while suppressing referrers when navigating to another origin.
	response
		.headers_mut()
		.insert(header::REFERRER_POLICY, "same-origin".parse().unwrap());
	response
		.headers_mut()
		.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
	response
		.headers_mut()
		.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
	if !response
		.headers()
		.contains_key(header::CONTENT_SECURITY_POLICY)
	{
		response.headers_mut().insert(
			header::CONTENT_SECURITY_POLICY,
			"frame-ancestors 'none'".parse().unwrap(),
		);
	}
	let is_html = response
		.headers()
		.get(header::CONTENT_TYPE)
		.and_then(|v| v.to_str().ok())
		.is_some_and(|ct| ct.starts_with("text/html"));
	if (is_html
		|| path.starts_with("/api/")
		|| path.starts_with("/scim/")
		|| path == "/audit.csv"
		|| path == "/use-cases.csv")
		&& !response.headers().contains_key(header::CACHE_CONTROL)
	{
		response
			.headers_mut()
			.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
	}
	response
}

async fn health() -> &'static str {
	"ok"
}

impl Config {
	pub fn oidc_enabled(&self) -> bool {
		self.mock_idp || (!self.issuer.is_empty() && !self.client_id.is_empty())
	}
}

fn login_error(state: &AppState, error: &str) -> Response {
	Html(ui::login_page(
		state.inner.config.oidc_enabled(),
		state.inner.config.break_glass.enabled,
		Some(error),
	))
	.into_response()
}

async fn login(State(state): State<AppState>, headers: HeaderMap) -> Response {
	if let Some(response) = native::redirect_signed_in(&state, &headers) {
		return response;
	}
	if !state.inner.config.gateway_ui_dir.is_empty() {
		return Redirect::to("/ui/login").into_response();
	}
	Html(ui::login_page(
		state.inner.config.oidc_enabled(),
		state.inner.config.break_glass.enabled,
		None,
	))
	.into_response()
}

const MAX_PENDING_LOGINS: usize = 4_096;

pub(crate) async fn read_body_limited(
	mut response: reqwest::Response,
	max_bytes: usize,
) -> Result<Vec<u8>, String> {
	if let Some(len) = response.content_length()
		&& len > max_bytes as u64
	{
		return Err(format!("response exceeded {max_bytes} bytes"));
	}
	let mut out = Vec::new();
	while let Some(chunk) = response.chunk().await.map_err(|error| error.to_string())? {
		if out.len().saturating_add(chunk.len()) > max_bytes {
			return Err(format!("response exceeded {max_bytes} bytes"));
		}
		out.extend_from_slice(&chunk);
	}
	Ok(out)
}

fn oidc_transport_error(error: &reqwest::Error) -> String {
	if error.is_timeout() {
		"request timed out".into()
	} else if let Some(status) = error.status() {
		format!("HTTP {}", status.as_u16())
	} else if error.is_redirect() {
		"unexpected redirect".into()
	} else if error.is_connect() {
		"could not connect to the identity provider".into()
	} else {
		"request failed".into()
	}
}

fn sanitise_oidc_message(raw: &str, max_chars: usize, fallback: &str) -> String {
	let cleaned: String = raw
		.chars()
		.map(|c| if c.is_control() { ' ' } else { c })
		.collect::<String>()
		.split_whitespace()
		.collect::<Vec<_>>()
		.join(" ")
		.chars()
		.take(max_chars)
		.collect();
	if cleaned.is_empty() {
		fallback.to_string()
	} else {
		cleaned
	}
}

/// Discovery and signing keys, fetched once and again when a key is unknown.
async fn load_provider(state: &AppState, refresh: bool) -> Result<Provider, String> {
	if !refresh && let Some(provider) = state.inner.provider.lock().expect("provider").clone() {
		return Ok(provider);
	}
	let config = &state.inner.config;
	let issuer = issuer_for(config.oidc_kind, &config.issuer);
	let client = reqwest::Client::builder()
		.redirect(reqwest::redirect::Policy::none())
		.timeout(Duration::from_secs(10))
		.build()
		.map_err(|_| "Could not build OIDC HTTP client.".to_string())?;
	let discovery_resp = client
		.get(format!(
			"{}/.well-known/openid-configuration",
			issuer.trim_end_matches('/')
		))
		.send()
		.await
		.and_then(|response| response.error_for_status())
		.map_err(|error| format!("OIDC discovery failed: {}", oidc_transport_error(&error)))?;
	let discovery_bytes = read_body_limited(discovery_resp, 1024 * 1024)
		.await
		.map_err(|_| "OIDC discovery failed: response was unreadable or too large.".to_string())?;
	let discovery: Discovery = serde_json::from_slice(&discovery_bytes)
		.map_err(|_| "OIDC discovery failed: invalid metadata response.".to_string())?;
	for (label, endpoint) in [
		("authorization_endpoint", &discovery.authorization_endpoint),
		("token_endpoint", &discovery.token_endpoint),
		("jwks_uri", &discovery.jwks_uri),
	] {
		validate_http_url(endpoint)
			.map_err(|msg| format!("OIDC discovery {label} is invalid: {msg}"))?;
	}
	let jwks_resp = client
		.get(&discovery.jwks_uri)
		.send()
		.await
		.and_then(|response| response.error_for_status())
		.map_err(|error| format!("OIDC signing keys failed: {}", oidc_transport_error(&error)))?;
	let jwks_bytes = read_body_limited(jwks_resp, 1024 * 1024)
		.await
		.map_err(|_| "OIDC signing keys failed: response was unreadable or too large.".to_string())?;
	let jwks: identity::JwkSet = serde_json::from_slice(&jwks_bytes)
		.map_err(|_| "OIDC signing keys failed: invalid JWKS metadata.".to_string())?;
	let provider = Provider { discovery, jwks };
	*state.inner.provider.lock().expect("provider") = Some(provider.clone());
	Ok(provider)
}

fn redirect_uri(state: &AppState, headers: &HeaderMap) -> String {
	let base = if state.inner.config.public_url.is_empty() {
		public_base(headers)
	} else {
		state
			.inner
			.config
			.public_url
			.trim_end_matches('/')
			.to_string()
	};
	format!("{base}/api/auth/callback")
}

async fn auth_start(State(state): State<AppState>, headers: HeaderMap) -> Response {
	if !state.inner.config.oidc_enabled() {
		return login_error(&state, "Single sign-on is not set up on this portal.");
	}
	let pkce = start_pkce();
	let redirect = redirect_uri(&state, &headers);
	let endpoint = if state.inner.config.mock_idp {
		format!("{}/mock-idp/authorize", public_base(&headers))
	} else {
		match load_provider(&state, false).await {
			Ok(provider) => provider.discovery.authorization_endpoint,
			Err(error) => return login_error(&state, &error),
		}
	};
	let url = identity::authorisation_url(
		&endpoint,
		&state.inner.config.client_id,
		&redirect,
		&pkce,
		"openid profile email",
	);
	let now = Utc::now();
	let mut pending = state.inner.pending.lock().expect("pending");
	pending.retain(|_, attempt| attempt.expires_at > now);
	while pending.len() >= MAX_PENDING_LOGINS {
		let Some(oldest) = pending
			.iter()
			.min_by_key(|(_, attempt)| attempt.expires_at)
			.map(|(key, _)| key.clone())
		else {
			break;
		};
		pending.remove(&oldest);
	}
	pending.insert(
		pkce.state.clone(),
		PendingLogin {
			challenge: pkce.challenge,
			verifier: pkce.verifier,
			nonce: pkce.nonce,
			expires_at: now + chrono::Duration::minutes(10),
		},
	);
	let mut response = Redirect::to(&url).into_response();
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
	response.headers_mut().insert(
		header::SET_COOKIE,
		format!(
			"magpie_login={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600{}",
			pkce.state,
			if state.inner.config.cookie_secure {
				"; Secure"
			} else {
				""
			}
		)
		.parse()
		.unwrap(),
	);
	response
}

async fn auth_callback(
	State(state): State<AppState>,
	headers: HeaderMap,
	axum::extract::Query(query): axum::extract::Query<CallbackQuery>,
) -> Response {
	if let Some(error) = &query.error {
		let detail = sanitise_oidc_message(
			query.error_description.as_deref().unwrap_or(error),
			200,
			"unknown error",
		);
		return login_error(
			&state,
			&format!("The identity provider refused the login: {detail}"),
		);
	}
	let (Some(code), Some(login_state)) = (query.code.as_deref(), query.state.as_deref()) else {
		return login_error(&state, "The identity provider did not return a code.");
	};
	if !read_cookie(&headers, "magpie_login")
		.is_some_and(|cookie| identity::constant_time_eq(cookie.as_bytes(), login_state.as_bytes()))
	{
		return login_error(
			&state,
			"This login attempt has expired or belongs to another browser.",
		);
	}
	let pending = state
		.inner
		.pending
		.lock()
		.expect("pending")
		.remove(login_state);
	let login_error_clear = |message: &str| {
		let mut response = login_error(&state, message);
		if let Ok(clear) = clear_login_cookie(state.inner.config.cookie_secure).parse() {
			response.headers_mut().append(header::SET_COOKIE, clear);
		}
		response
	};
	let Some(pending) = pending else {
		return login_error_clear("This login attempt has expired.");
	};
	if pending.expires_at <= Utc::now() {
		return login_error_clear("This login attempt has expired.");
	}
	let finish_oidc = |claims: &IdClaims| {
		let mut response = finish_login(&state, &headers, claims, false, None);
		if response.status().is_redirection()
			&& let Ok(clear) = clear_login_cookie(state.inner.config.cookie_secure).parse()
		{
			response.headers_mut().append(header::SET_COOKIE, clear);
		}
		response
	};
	if !state.inner.config.mock_idp {
		return match oidc_exchange(&state, &headers, code, &pending).await {
			Ok(claims) => finish_oidc(&claims),
			Err(error) => login_error_clear(&error),
		};
	}
	let issued = state.inner.codes.lock().expect("codes").remove(code);
	let Some(issued) = issued else {
		return login_error_clear("The identity provider did not return a known code.");
	};
	if issued.challenge != pending.challenge {
		return login_error_clear("PKCE check failed.");
	}
	let claims = match verify_hs256(
		&issued_token(&state, &issued),
		state.inner.config.hmac_secret.as_bytes(),
		&state.inner.config.audience,
		Some(&pending.nonce),
	) {
		Ok(claims) => claims,
		Err(error) => {
			return login_error_clear(&error.to_string());
		},
	};
	finish_oidc(&claims)
}

#[derive(Deserialize)]
struct TokenResponse {
	id_token: String,
}

/// Authorisation-code exchange with the PKCE verifier, then ID token checks.
async fn oidc_exchange(
	state: &AppState,
	headers: &HeaderMap,
	code: &str,
	pending: &PendingLogin,
) -> Result<IdClaims, String> {
	let config = &state.inner.config;
	let provider = load_provider(state, false).await?;
	let redirect = redirect_uri(state, headers);
	let mut form = vec![
		("grant_type", "authorization_code"),
		("code", code),
		("redirect_uri", redirect.as_str()),
		("client_id", config.client_id.as_str()),
		("code_verifier", pending.verifier.as_str()),
	];
	if !config.client_secret.is_empty() {
		form.push(("client_secret", config.client_secret.as_str()));
	}
	let client = reqwest::Client::builder()
		.redirect(reqwest::redirect::Policy::none())
		.timeout(Duration::from_secs(10))
		.build()
		.map_err(|_| "Could not build OIDC HTTP client.".to_string())?;
	let response = client
		.post(&provider.discovery.token_endpoint)
		.form(&form)
		.send()
		.await
		.map_err(|error| format!("Token exchange failed: {}", oidc_transport_error(&error)))?;
	if response.status().is_redirection() {
		return Err("Token exchange failed: unexpected redirect.".into());
	}
	if !response.status().is_success() {
		let status = response.status();
		let body = read_body_limited(response, 64 * 1024)
			.await
			.ok()
			.and_then(|bytes| String::from_utf8(bytes).ok())
			.unwrap_or_default();
		let reason = serde_json::from_str::<Value>(&body)
			.ok()
			.and_then(|value| {
				value
					.get("error")
					.and_then(Value::as_str)
					.map(|raw| sanitise_oidc_message(raw, 120, &status.to_string()))
			})
			.unwrap_or_else(|| status.to_string());
		return Err(format!("Token exchange failed: {reason}"));
	}
	let token_bytes = read_body_limited(response, 256 * 1024)
		.await
		.map_err(|_| "Token exchange failed: response was unreadable or too large.".to_string())?;
	let token: TokenResponse = serde_json::from_slice(&token_bytes)
		.map_err(|_| "Token exchange failed: invalid token response.".to_string())?;
	let verify = |provider: &Provider| {
		identity::verify_with_jwks(
			&token.id_token,
			&provider.jwks,
			&provider.discovery.issuer,
			&config.client_id,
			Some(&pending.nonce),
		)
	};
	match verify(&provider) {
		Ok(claims) => Ok(claims),
		Err(error) if error.to_string().contains("No identity provider key") => {
			verify(&load_provider(state, true).await?).map_err(|error| error.to_string())
		},
		Err(error) => Err(error.to_string()),
	}
}

fn issued_token(state: &AppState, issued: &IssuedCode) -> String {
	identity::issue_hs256(&issued.claims, state.inner.config.hmac_secret.as_bytes())
		.unwrap_or_default()
}

fn finish_login(
	state: &AppState,
	headers: &HeaderMap,
	claims: &IdClaims,
	break_glass: bool,
	expected_password_hash: Option<&str>,
) -> Response {
	let mut groups = claims.groups.clone();
	groups.extend(claims.roles.clone());
	let roles = roles_from_groups(&groups, &state.inner.config.role_map);
	let now = Utc::now();
	let email = claims
		.email
		.as_deref()
		.or(claims.preferred_username.as_deref())
		.unwrap_or("");
	let (mut record, _) = match state.inner.codec.issue(
		&claims.sub,
		email,
		claims.name.as_deref().unwrap_or(&claims.sub),
		roles,
		now,
		break_glass,
	) {
		Ok(pair) => pair,
		Err(error) => {
			return login_error(state, &error.to_string());
		},
	};
	record.identity_groups = groups;
	let (record, cookie) = match state.inner.codec.touch(record, now) {
		Ok(pair) => pair,
		Err(error) => return login_error(state, &error.to_string()),
	};
	let user = magpie::rbac::PortalUser {
		subject: record.subject.clone(),
		name: record.name.clone(),
		email: record.email.clone(),
		last_login: now.to_rfc3339(),
		disabled: false,
	};
	{
		let store = state.inner.store.lock().expect("db");
		if let Some(expected) = expected_password_hash
			&& store
				.local_account(&record.subject)
				.ok()
				.flatten()
				.is_none_or(|a| a.password_hash != expected)
		{
			return login_error(state, "Password changed. Please sign in again.");
		}

		if store.remember_portal_user(&user).is_err() {
			return login_error(state, "Could not save the signed-in user.");
		}
		if !break_glass
			&& !matches!(store.portal_user(&record.subject), Ok(Some(ref user)) if !user.disabled)
		{
			return login_error(
				state,
				"Your portal account is disabled. Contact an access administrator.",
			);
		}
		let _ = store.prune_expired_sessions(Utc::now());
		if store
			.put_session(
				&record.session_id,
				&record.subject,
				&serde_json::to_string(&record).unwrap_or_default(),
				&record.absolute_expiry.to_rfc3339(),
			)
			.is_err()
		{
			return login_error(state, "Could not create the session.");
		}
	}
	let _ = record_audit(
		state,
		"login",
		session_actor(&record),
		"",
		"",
		"",
		"allow",
		if break_glass {
			"break-glass login"
		} else {
			if claims.iss == "local" {
				"local account login"
			} else {
				"oidc login"
			}
		},
	);
	let mut response = Redirect::to(if state.inner.config.gateway_admin_url.is_empty() {
		"/dashboard"
	} else {
		"/"
	})
	.into_response();
	let _ = headers;
	response.headers_mut().insert(
		header::SET_COOKIE,
		session_cookie(
			&cookie,
			state.inner.config.cookie_secure,
			state.inner.config.absolute,
		)
		.parse()
		.expect("cookie"),
	);
	response
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
	if let Ok((session, _)) = session_from(&state, &headers) {
		let _ = state
			.inner
			.store
			.lock()
			.expect("db")
			.delete_session(&session.session_id);
		let _ = record_audit(
			&state,
			"logout",
			session_actor(&session),
			"",
			"",
			"",
			"allow",
			"logout",
		);
	}
	let mut response = Redirect::to("/login").into_response();
	response.headers_mut().insert(
		header::SET_COOKIE,
		clear_session_cookie(state.inner.config.cookie_secure)
			.parse()
			.expect("cookie"),
	);
	response
}

#[derive(Deserialize)]
struct LogoutForm {
	logout_token: String,
}

async fn backchannel(State(state): State<AppState>, Form(form): Form<LogoutForm>) -> Response {
	let claims = if state.inner.config.mock_idp {
		match verify_hs256(
			&form.logout_token,
			state.inner.config.hmac_secret.as_bytes(),
			&state.inner.config.audience,
			None,
		) {
			Ok(claims) => claims,
			Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
		}
	} else if state.inner.config.oidc_enabled() {
		let provider = match load_provider(&state, false).await {
			Ok(provider) => provider,
			Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
		};
		let verify = |provider: &Provider| {
			identity::verify_with_jwks(
				&form.logout_token,
				&provider.jwks,
				&provider.discovery.issuer,
				&state.inner.config.client_id,
				None,
			)
		};
		match verify(&provider) {
			Ok(claims) => claims,
			Err(error) if error.to_string().contains("No identity provider key") => {
				let refreshed = match load_provider(&state, true).await {
					Ok(provider) => provider,
					Err(err) => return (StatusCode::BAD_REQUEST, err).into_response(),
				};
				match verify(&refreshed) {
					Ok(claims) => claims,
					Err(err) => return (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
				}
			},
			Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
		}
	} else {
		return (
			StatusCode::BAD_REQUEST,
			"OIDC is not configured for back-channel logout.",
		)
			.into_response();
	};
	if claims.nonce.is_some() {
		return (
			StatusCode::BAD_REQUEST,
			"Logout token must not contain a nonce claim.",
		)
			.into_response();
	}
	let subject = match identity::logout_subject(&claims) {
		Ok(subject) => subject,
		Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
	};
	let removed = state
		.inner
		.store
		.lock()
		.expect("db")
		.delete_sessions_for_subject(&subject)
		.unwrap_or(0);
	let _ = record_audit(
		&state,
		"logout",
		&subject,
		"",
		"",
		"",
		"allow",
		"back-channel logout",
	);
	(StatusCode::OK, format!("ended {removed} session(s)")).into_response()
}

#[derive(Deserialize)]
struct GlassForm {
	username: String,
	password: String,
}

async fn break_glass_login(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<GlassForm>,
) -> Response {
	accounts::local_login(state, headers, form).await
}

async fn saml() -> Response {
	(
		StatusCode::NOT_IMPLEMENTED,
		"SAML 2.0 is not a supported login method. Unsigned assertions are rejected. Use OIDC.",
	)
		.into_response()
}

#[derive(Deserialize)]
struct MockQuery {
	state: String,
}

async fn mock_authorize(
	State(state): State<AppState>,
	headers: HeaderMap,
	axum::extract::Query(query): axum::extract::Query<MockQuery>,
) -> Response {
	if !state.inner.config.mock_idp {
		return StatusCode::NOT_FOUND.into_response();
	}
	let base = public_base(&headers);
	Html(ui::mock_idp_page(
		&query.state,
		&format!("{base}/mock-idp/authorize"),
	))
	.into_response()
}

#[derive(Deserialize)]
struct MockForm {
	state: String,
	who: String,
}

async fn mock_continue(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<MockForm>,
) -> Response {
	if !state.inner.config.mock_idp {
		return StatusCode::NOT_FOUND.into_response();
	}
	let Some((nonce, challenge)) = state
		.inner
		.pending
		.lock()
		.expect("pending")
		.get(&form.state)
		.map(|item| (item.nonce.clone(), item.challenge.clone()))
	else {
		return (StatusCode::BAD_REQUEST, "unknown login state").into_response();
	};
	let code = magpie::new_id();
	let claims = mock_claims(&form.who, &nonce, &state.inner.config.audience);
	let Some(claims) = claims else {
		return (StatusCode::BAD_REQUEST, "unknown example user").into_response();
	};
	state
		.inner
		.codes
		.lock()
		.expect("codes")
		.insert(code.clone(), IssuedCode { challenge, claims });
	let base = public_base(&headers);
	Redirect::to(&format!(
		"{base}/api/auth/callback?code={code}&state={}",
		form.state
	))
	.into_response()
}

async fn mock_token() -> StatusCode {
	StatusCode::NO_CONTENT
}

async fn mock_discovery(headers: HeaderMap) -> Json<Value> {
	let base = public_base(&headers);
	Json(json!({
		"issuer": format!("{base}/mock-idp"),
		"authorization_endpoint": format!("{base}/mock-idp/authorize"),
		"token_endpoint": format!("{base}/mock-idp/token"),
		"response_types_supported": ["code"],
		"subject_types_supported": ["public"],
		"id_token_signing_alg_values_supported": ["HS256"],
		"code_challenge_methods_supported": ["S256"]
	}))
}

#[allow(clippy::result_large_err)]
fn session_from(
	state: &AppState,
	headers: &HeaderMap,
) -> Result<(SessionRecord, String), Response> {
	let cookie =
		read_cookie(headers, "magpie_session").ok_or_else(|| Redirect::to("/login").into_response())?;
	let opened = state
		.inner
		.codec
		.open(&cookie, Utc::now())
		.map_err(|_| Redirect::to("/login").into_response())?;
	// Keep validation and renewal under one lock so disabling a user cannot
	// race with renewal and recreate a revoked session.
	let store = state.inner.store.lock().expect("db");
	let stored = store.get_session(&opened.session_id).ok().flatten();
	if !opened.break_glass {
		let user = store.portal_user(&opened.subject);
		if !matches!(user, Ok(Some(ref user)) if !user.disabled) {
			return Err(
				(
					StatusCode::FORBIDDEN,
					"Your portal account is disabled or requires a new sign-in.",
				)
					.into_response(),
			);
		}
	}
	if stored.is_none() {
		return Err(Redirect::to("/login").into_response());
	}
	let (touched, resealed) = state
		.inner
		.codec
		.touch(opened, Utc::now())
		.map_err(|_| Redirect::to("/login").into_response())?;
	let _ = store.put_session(
		&touched.session_id,
		&touched.subject,
		&serde_json::to_string(&touched).unwrap_or_default(),
		&touched.absolute_expiry.to_rfc3339(),
	);
	Ok((touched, resealed))
}

fn viewer_of(state: &AppState, session: &SessionRecord) -> ui::Viewer {
	ui::Viewer {
		name: session.name.clone(),
		email: session.email.clone(),
		roles: access::role_names(state, session),
		permissions: access::permissions(state, session),
		break_glass: session.break_glass,
	}
}

fn page(state: &AppState, headers: &HeaderMap, path: &str, title: &str, body: String) -> Response {
	let (enforcing, trial) = cohort_names(state);
	let body = match load_settings(state).guardrail_mode {
		guardrail::Mode::LogOnly if enforcing.is_empty() => format!(
			r#"<p class="banner warn" role="status">Log-only trial: policies are evaluated and logged, but traffic is not blocked or changed. Kill switches are also log-only. You can enforce one group from Settings without changing everyone else.</p>{body}"#
		),
		guardrail::Mode::LogOnly => format!(
			r#"<p class="banner warn" role="status">Organisation default is a log-only trial. {cohort} Everyone else is unchanged, and a group can be switched back from Settings.</p>{body}"#,
			cohort = if enforcing.len() == 1 {
				"1 group set to Enforcing applies its actions now.".to_string()
			} else {
				format!(
					"{} groups set to Enforcing apply their actions now.",
					enforcing.len()
				)
			}
		),
		guardrail::Mode::Enforce if !trial.is_empty() => format!(
			r#"<p class="banner warn" role="status">Enforcement is on for people who follow the organisation default. {cohort}</p>{body}"#,
			cohort = if trial.len() == 1 {
				"1 group is still on trial, and that can be changed per group in Settings.".to_string()
			} else {
				format!(
					"{} groups are still on trial, and that can be changed per group in Settings.",
					trial.len()
				)
			}
		),
		guardrail::Mode::Enforce => body,
	};
	match session_from(state, headers) {
		Ok((session, cookie)) => {
			if !access::allows(state, &session, access::page_permission(path)) {
				return (StatusCode::FORBIDDEN, "Your role cannot view this page.").into_response();
			}
			if headers.get("x-magpie-view").is_some_and(|v| v == "1") {
				return (
					[
						(header::CACHE_CONTROL, "no-store".to_string()),
						(
							header::SET_COOKIE,
							session_cookie(
								&cookie,
								state.inner.config.cookie_secure,
								state.inner.config.absolute,
							),
						),
					],
					Json(json!({"title":title,"body":body})),
				)
					.into_response();
			}
			if !state.inner.config.gateway_ui_dir.is_empty() {
				return Redirect::to(&format!("/ui/governance{path}")).into_response();
			}
			let mut response = Html(ui::layout(
				title,
				path,
				Some(&viewer_of(state, &session)),
				state.inner.config.demo,
				&body,
			))
			.into_response();
			if let Ok(value) = session_cookie(
				&cookie,
				state.inner.config.cookie_secure,
				state.inner.config.absolute,
			)
			.parse()
			{
				response.headers_mut().insert(header::SET_COOKIE, value);
			}
			response
		},
		Err(response) if state.inner.config.demo => {
			let viewer = ui::Viewer {
				name: "Alex Nguyen".into(),
				email: "alex.nguyen@example.gov.au".into(),
				roles: vec!["Auditor".into()],
				permissions: magpie::rbac::ACTIONS.iter().map(|(p, _, _)| *p).collect(),
				break_glass: false,
			};
			let _ = response;
			Html(ui::layout(title, path, Some(&viewer), true, &body)).into_response()
		},
		Err(response) => response,
	}
}

#[allow(clippy::result_large_err)]
fn require(
	state: &AppState,
	headers: &HeaderMap,
	permission: Permission,
) -> Result<SessionRecord, Response> {
	if state.inner.config.demo && read_cookie(headers, "magpie_session").is_none() {
		return Err(
			(
				StatusCode::FORBIDDEN,
				"Example mode can read pages. Sign in to change anything.",
			)
				.into_response(),
		);
	}
	let (session, _) = session_from(state, headers)?;
	if !access::allows(state, &session, permission) {
		return Err((StatusCode::FORBIDDEN, "Your role cannot do that.").into_response());
	}
	Ok(session)
}

async fn dashboard(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let events = state
		.inner
		.store
		.lock()
		.expect("db")
		.search_audit(&AuditQuery {
			limit: 500,
			..AuditQuery::default()
		})
		.unwrap_or_default();
	let count = |kind: &str| {
		events
			.iter()
			.filter(|event| event.kind == kind || event.decision == kind)
			.count()
	};
	let body = format!(
		r#"
<div class="cards">
<div class="card"><strong>{}</strong>Decisions</div>
<div class="card"><strong>{}</strong>Blocks</div>
<div class="card"><strong>{}</strong>DLP hits</div>
<div class="card"><strong>{}</strong>Logins</div>
</div>
<h2>Top tools</h2>
{}
<h2>Top agents</h2>
{}
<h2>Recent decisions</h2>
{}
<p class="muted">Counts come from the audit log. Full payloads are off unless a setting turns them on.</p>"#,
		events.len(),
		events
			.iter()
			.filter(|event| event.decision == "block")
			.count(),
		events
			.iter()
			.filter(|event| {
				event
					.detail
					.get("hits")
					.and_then(Value::as_array)
					.is_some_and(|hits| !hits.is_empty())
			})
			.count(),
		count("login"),
		tally_table(&events, |event| event.tool.as_str(), "Tool"),
		tally_table(&events, |event| event.agent_id.as_str(), "Agent"),
		table(
			&[
				"When", "Actor", "Agent", "Model", "Tool", "Decision", "Reason"
			],
			&rows_audit(&events[..events.len().min(8)])
		)
	);
	page(&state, &headers, "/dashboard", "Dashboard", body)
}

async fn agents_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let docs = state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("agent")
		.unwrap_or_default();
	let rows = docs
		.iter()
		.map(|doc| {
			vec![
				doc.body["name"].as_str().unwrap_or(&doc.id).to_string(),
				doc.body["owner"].as_str().unwrap_or("").to_string(),
				doc.body["tools"].to_string(),
				doc.body["models"].to_string(),
			]
		})
		.collect::<Vec<_>>();
	page(
		&state,
		&headers,
		"/agents",
		"Agents and clients",
		table(
			&["Agent", "Owner", "Approved tools", "Approved models"],
			&rows,
		),
	)
}

async fn catalogue_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let tools = state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("tool")
		.unwrap_or_default();
	let rows = tools
		.iter()
		.map(|doc| {
			vec![
				doc.body["server"].as_str().unwrap_or("").to_string(),
				doc.body["name"].as_str().unwrap_or(&doc.id).to_string(),
				doc.body["status"].as_str().unwrap_or("").to_string(),
				doc.body["classification"]
					.as_str()
					.unwrap_or("")
					.to_string(),
			]
		})
		.collect::<Vec<_>>();
	page(
		&state,
		&headers,
		"/catalogue",
		"MCP servers and tools",
		format!(
			"<p>Anything that is not approved is denied when a tool call reaches the guardrail.</p>{}",
			table(&["Server", "Tool", "Status", "Classification"], &rows)
		),
	)
}

async fn providers_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let docs = state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("provider")
		.unwrap_or_default();
	let rows = docs
		.iter()
		.map(|doc| {
			let region = doc.body["region"].as_str().unwrap_or("");
			vec![
				doc.body["name"].as_str().unwrap_or(&doc.id).to_string(),
				region.to_string(),
				magpie::sovereignty::residency_label(region).to_string(),
				doc.body["kind"].as_str().unwrap_or("model").to_string(),
			]
		})
		.collect::<Vec<_>>();
	let settings = load_settings(&state);
	let mode = if settings.sovereign_mode { "on" } else { "off" };
	page(
		&state,
		&headers,
		"/providers",
		"Providers and routes",
		format!(
			"<p>Sovereign mode is {mode}. A provider outside Australia is blocked while it is on, and OFFICIAL: Sensitive and above stays on Australian regions even when it is off.</p>{}",
			table(&["Name", "Region", "Residency", "Kind"], &rows)
		),
	)
}

async fn policies_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let sample = magpie::policy::VisualPolicy {
		name: "Example tool allow list".into(),
		effect: magpie::policy::Effect::Allow,
		all: vec![magpie::policy::Clause {
			field: "mcp.tool.name".into(),
			op: "in".into(),
			value: json!(["example_search"]),
		}],
	};
	let generated = magpie::policy::generate(&sample)
		.map(|item| item.expression)
		.unwrap_or_else(|error| error.to_string());
	let tested = magpie::policy::test_expression(
		&generated,
		&json!({"mcp": {"tool": {"name": "example_search"}}}),
	);
	let stored = state
		.inner
		.store
		.lock()
		.expect("db")
		.get_document("policy", "approved-tools")
		.ok()
		.flatten()
		.and_then(|doc| {
			doc
				.body
				.get("cel")
				.and_then(|value| value.as_str())
				.map(str::to_string)
		})
		.unwrap_or_else(|| "false".into());
	let body = format!(
		r#"<p>The visual editor writes CEL. Tool and JWT fields can be attached to the proxy as an allow rule. Marking and region rules are enforced by this portal's guardrail. An empty approved-tool list is <code>false</code>, which denies every tool.</p>
<h2>Approved tools</h2>
<pre>{}</pre>
<h2>Example</h2>
<pre>{}</pre>
<p>Sample request result: {}</p>
<form method="post" action="/policies">
<input type="hidden" name="mode" value="visual">
<label for="field">Field</label>
<select id="field" name="field">
<option>mcp.tool.name</option>
<option>jwt.groups</option>
<option>destination.region</option>
<option>marking</option>
</select>
<label for="op">Operator</label>
<select id="op" name="op"><option>eq</option><option selected>in</option><option>not_in</option></select>
<label for="value">Value</label>
<input id="value" name="value" value="example_search" required>
<button type="submit">Generate CEL</button>
</form>
<h2>Raw CEL</h2>
<form method="post" action="/policies">
<input type="hidden" name="mode" value="raw">
<label for="raw">Expression</label>
<textarea id="raw" name="raw" rows="4" required>{}</textarea>
<button type="submit">Check and save</button>
</form>
{}"#,
		ui::esc(&stored),
		ui::esc(&generated),
		ui::esc(
			&tested
				.value
				.map(|value| value.to_string())
				.unwrap_or_else(|| tested.error.unwrap_or_default())
		),
		ui::esc(&generated),
		pending_html(&state)
	);
	page(&state, &headers, "/policies", "Policies", body)
}

#[derive(Deserialize)]
struct PolicyForm {
	#[serde(default)]
	mode: String,
	#[serde(default)]
	field: String,
	#[serde(default)]
	op: String,
	#[serde(default)]
	value: String,
	#[serde(default)]
	raw: String,
}

async fn policies_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<PolicyForm>,
) -> Response {
	let session = match require(&state, &headers, Permission::EditPolicy) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let (expression, note) = if form.mode == "raw" {
		if form.raw.trim().is_empty() || form.raw.len() > 16_384 {
			return (
				StatusCode::BAD_REQUEST,
				"Provide a CEL expression between 1 byte and 16 KB.",
			)
				.into_response();
		}
		let tested = magpie::policy::test_expression(
			&form.raw,
			&json!({"mcp": {"tool": {"name": "example_search"}}}),
		);
		if !tested.compiled {
			return page(
				&state,
				&headers,
				"/policies",
				"Policies",
				format!(
					"<p role=\"alert\">{}</p>",
					ui::esc(
						&tested
							.error
							.unwrap_or_else(|| "CEL did not compile.".into())
					)
				),
			);
		}
		(
			form.raw,
			"Raw CEL compiled against the sample request.".to_string(),
		)
	} else {
		let value = if form.op == "eq" {
			json!(form.value)
		} else {
			json!(
				form
					.value
					.split(',')
					.map(|item| item.trim())
					.filter(|item| !item.is_empty())
					.collect::<Vec<_>>()
			)
		};
		let policy = magpie::policy::VisualPolicy {
			name: "portal".into(),
			effect: magpie::policy::Effect::Allow,
			all: vec![magpie::policy::Clause {
				field: form.field,
				op: form.op,
				value,
			}],
		};
		match magpie::policy::generate(&policy) {
			Ok(item) => (item.expression, item.note),
			Err(error) => {
				return page(
					&state,
					&headers,
					"/policies",
					"Policies",
					format!("<p role=\"alert\">{}</p>", ui::esc(&error.to_string())),
				);
			},
		}
	};
	let tested = magpie::policy::test_expression(
		&expression,
		&json!({"mcp": {"tool": {"name": "example_search"}}, "destination": {"region": "ap-southeast-2"}}),
	);
	let actor = session_actor(&session);
	let status = save_revision(
		&state,
		"policy",
		"portal",
		actor,
		json!({"cel": expression}),
		second_person(&state),
	);
	let waiting = match status {
		Ok(magpie::change::RevisionStatus::Pending) => {
			let _ = record_audit(
				&state,
				"policy",
				actor,
				"",
				"",
				"",
				"log",
				"Policy change pending approval",
			);
			"Saved as a pending revision. A different person has to approve it before it is active."
		},
		Ok(_) => {
			let _ = record_audit(
				&state,
				"policy",
				actor,
				"",
				"",
				"",
				"log",
				"Policy change active",
			);
			"Saved and active."
		},
		Err(_) => "The revision could not be stored.",
	};
	let test_summary = match (&tested.value, &tested.error) {
		(Some(value), _) => format!("compiled (sample result: {value})"),
		(None, Some(error)) => format!("error: {error}"),
		(None, None) if tested.compiled => "compiled".to_string(),
		(None, None) => "did not compile".to_string(),
	};
	page(
		&state,
		&headers,
		"/policies",
		"Policies",
		format!(
			"<pre>{}</pre><p>{}</p><p>Test: {}</p><p>{}</p>{}",
			ui::esc(&expression),
			ui::esc(&note),
			ui::esc(&test_summary),
			ui::esc(waiting),
			pending_html(&state)
		),
	)
}

#[derive(Deserialize)]
struct DlpPageQuery {
	saved: Option<String>,
}

async fn dlp_page(
	State(state): State<AppState>,
	headers: HeaderMap,
	Query(query): Query<DlpPageQuery>,
) -> Response {
	let disabled = if require(&state, &headers, Permission::EditDlp).is_ok() {
		""
	} else {
		"disabled"
	};
	let rules = load_rules(&state);
	let mode = load_settings(&state).guardrail_mode;
	let mut rows = vec![];
	for rule in &rules {
		let kind = serde_json::to_value(rule.kind)
			.unwrap()
			.as_str()
			.unwrap()
			.to_string();
		let mut options = String::new();
		for action in [
			dlp::Action::Allow,
			dlp::Action::Log,
			dlp::Action::Redact,
			dlp::Action::Mask,
			dlp::Action::Tokenise,
			dlp::Action::Block,
			dlp::Action::RequireApproval,
		] {
			let value = serde_json::to_value(action)
				.unwrap()
				.as_str()
				.unwrap()
				.to_string();
			options.push_str(&format!(
				"<option value=\"{}\" {}>{}</option>",
				value,
				if rule.action == action {
					"selected"
				} else {
					""
				},
				action.as_str()
			));
		}
		let effective = if !rule.enabled {
			"Off: no findings or actions".to_string()
		} else if mode == guardrail::Mode::LogOnly {
			format!("Observe only · would {}", rule.action.as_str())
		} else {
			format!("On · {}", rule.action.as_str())
		};
		let effective = if rule.exceptions.is_empty() {
			effective
		} else {
			format!("{effective} · {} exact exceptions", rule.exceptions.len())
		};
		let operation = if rule.enabled { "disable" } else { "enable" };
		let operation_label = if rule.enabled {
			"Disable detector"
		} else {
			"Enable detector"
		};
		rows.push(vec![dlp::kind_name(rule.kind).into(), effective, format!(r#"<form method="post" action="/dlp/rules"><input type="hidden" name="kind" value="{kind}"><label class="small" for="action-{kind}">Action for {kind}</label><select id="action-{kind}" name="action" {disabled}>{options}</select> <button type="submit" name="operation" value="save" {disabled}>Save action</button> <button type="submit" name="operation" value="{operation}" {disabled}>{operation_label}</button><details><summary>More options</summary><button type="submit" name="operation" value="restore" {disabled}>Restore default</button></details></form>"#)]);
	}
	let body = format!(
		r#"<p>Australian identifiers are inspected locally in prompts and responses passing through Magpie guardrails. Each detector has its own action. Saved changes follow the approval setting and apply without a redeploy.</p>
<p><a href="/settings">Manage log-only or enforcement mode</a> · <a href="/australia">Australian assurance and detector coverage</a></p>
<p class="banner">Log-only records what the policy would do and sends traffic unchanged. Redact, mask, tokenise and block take effect in enforcement mode. This test always shows a sanitised preview.</p>
<p><a href="/controls">View all controls and framework coverage</a></p>
<p>Disable removes this detector’s findings and actions. Allow still detects and records findings. Restore default enables the detector, resets its action and removes its exceptions. Changes may need a different person’s approval; the table always shows the active revision. Marking and caveat detection settings do not disable built-in classification routing. Disabling Presidio also stops requests to its analyser.</p>
<p><a href="/ui/dlp-tuning">Tune false positives with a before-and-after test</a> · <a href="/ui/help/dlp">Step-by-step DLP guide</a></p><h2>Detector actions</h2>{}
<p>Mask reveals the final two characters. Tokenise creates a keyed, non-reversible pseudonym. Public ABNs and ACNs can be set to allow where your organisation permits it.</p>
<section id="pending-changes" aria-label="Change approvals">{}</section>
<h2>Test Australian privacy controls</h2>
<p>Use synthetic examples. Test text is not saved to the audit log or sent to an AI model. TFNs detected by context or a candidate checksum are not verified with the ATO.</p>
<form method="post" action="/dlp"><label for="text">Text to check</label><textarea id="text" name="text" rows="4" required {disabled}></textarea><button type="submit" {disabled}>Run DLP</button></form>"#,
		table_with_actions(
			&["Detector", "Effective state", "Change or disable"],
			&rows,
			&[2]
		),
		pending_html(&state)
	);
	let notice = match query.saved.as_deref() {
		Some("pending") => {
			"<p role=\"status\"><strong>Change saved for approval.</strong> The active rule has not changed. A different authorised person must approve it under Pending changes below.</p>"
		},
		Some("active") => {
			"<p role=\"status\"><strong>Change saved and active.</strong> The table shows the current rule.</p>"
		},
		_ => "",
	};
	page(
		&state,
		&headers,
		"/dlp",
		"Australian privacy",
		format!("{notice}{body}"),
	)
}

#[derive(Deserialize)]
struct DlpRuleForm {
	kind: dlp::HitKind,
	action: dlp::Action,
	enabled: Option<bool>,
	operation: Option<String>,
}

async fn dlp_rule_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<DlpRuleForm>,
) -> Response {
	let session = match require(&state, &headers, Permission::EditDlp) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let Some(mut rule) = load_rules(&state).into_iter().find(|r| r.kind == form.kind) else {
		return StatusCode::BAD_REQUEST.into_response();
	};
	match form.operation.as_deref() {
		Some("restore") => {
			let default = dlp::default_rules()
				.into_iter()
				.find(|r| r.kind == form.kind)
				.unwrap();
			rule.action = default.action;
			rule.enabled = default.enabled;
			rule.exceptions.clear();
		},
		Some("disable") => rule.enabled = false,
		Some("enable") => rule.enabled = true,
		None | Some("save") => {
			rule.action = form.action;
			if let Some(enabled) = form.enabled {
				rule.enabled = enabled;
			}
		},
		_ => return StatusCode::BAD_REQUEST.into_response(),
	}
	let actor = session_actor(&session);
	match save_revision(
		&state,
		"dlp_rule",
		&rule.id,
		actor,
		json!(rule),
		second_person(&state),
	) {
		Ok(status) => {
			let pending = status == magpie::change::RevisionStatus::Pending;
			let _ = record_audit(
				&state,
				"policy",
				actor,
				"",
				"",
				"",
				"log",
				&format!(
					"DLP {} change {}",
					dlp::kind_name(rule.kind),
					if pending {
						"pending approval"
					} else {
						"active"
					}
				),
			);
			Redirect::to(if pending {
				"/dlp?saved=pending"
			} else {
				"/dlp?saved=active"
			})
			.into_response()
		},
		Err(_) => (
			StatusCode::INTERNAL_SERVER_ERROR,
			"The rule could not be saved.",
		)
			.into_response(),
	}
}

#[derive(Deserialize)]
struct DlpForm {
	text: String,
}

async fn dlp_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<DlpForm>,
) -> Response {
	if let Err(response) = require(&state, &headers, Permission::EditDlp) {
		return response;
	}
	if form.text.len() > 65_536 {
		return (StatusCode::BAD_REQUEST, "Use a sample of at most 64 KB.").into_response();
	}
	let outcome = dlp::inspect(
		&form.text,
		&Default::default(),
		&load_rules(&state),
		&[],
		state.inner.config.session_secret.as_bytes(),
	);
	let preview = dlp::inspect(
		&form.text,
		&Default::default(),
		&dlp::default_rules(),
		&[],
		state.inner.config.session_secret.as_bytes(),
	);
	page(
		&state,
		&headers,
		"/dlp",
		"Australian privacy",
		format!(
			"<p>Configured action: {}</p><h2>Sanitised preview</h2><pre>{}</pre><p>{} hit(s). Original values are withheld, including for allow and log rules.</p><p><a href=\"/dlp\">Back to Australian privacy controls</a></p>",
			ui::esc(outcome.action.as_str()),
			ui::esc(&preview.output),
			outcome.hits.len()
		),
	)
}

#[derive(Deserialize)]
struct AuditFilter {
	#[serde(default)]
	decision: String,
	#[serde(default)]
	actor: String,
	#[serde(default)]
	kind: String,
}

async fn audit_page(
	State(state): State<AppState>,
	headers: HeaderMap,
	Query(filter): Query<AuditFilter>,
) -> Response {
	if let Err(response) = require(&state, &headers, Permission::ReadAudit)
		&& !state.inner.config.demo
	{
		return response;
	}
	let query = AuditQuery {
		limit: 100,
		decision: blank_to_none(&filter.decision),
		actor: blank_to_none(&filter.actor),
		kind: blank_to_none(&filter.kind),
		..AuditQuery::default()
	};
	let events = state
		.inner
		.store
		.lock()
		.expect("db")
		.search_audit(&query)
		.unwrap_or_default();
	let mut csv_url = reqwest::Url::parse("http://localhost/audit.csv").expect("url");
	{
		let mut pairs = csv_url.query_pairs_mut();
		if !filter.decision.trim().is_empty() {
			pairs.append_pair("decision", filter.decision.trim());
		}
		if !filter.actor.trim().is_empty() {
			pairs.append_pair("actor", filter.actor.trim());
		}
		if !filter.kind.trim().is_empty() {
			pairs.append_pair("kind", filter.kind.trim());
		}
	}
	let csv_href = match csv_url.query() {
		Some(q) if !q.is_empty() => format!("/audit.csv?{q}"),
		_ => "/audit.csv".into(),
	};
	let body = format!(
		r#"<form method="get" action="/audit">
<label for="decision">Decision</label>
<input id="decision" name="decision" value="{}">
<label for="actor">Actor</label>
<input id="actor" name="actor" value="{}">
<label for="kind">Kind</label>
<input id="kind" name="kind" value="{}">
<button type="submit">Filter</button>
</form>
<p><a href="{}">Export CSV</a></p>
{}"#,
		ui::esc(&filter.decision),
		ui::esc(&filter.actor),
		ui::esc(&filter.kind),
		ui::esc(&csv_href),
		table_with_actions(
			&[
				"When",
				"Kind",
				"Actor",
				"Agent",
				"Model",
				"Tool",
				"Decision",
				"Reason",
				"DLP tuning"
			],
			&rows_audit_full(&events),
			&[8]
		)
	);
	page(&state, &headers, "/audit", "Audit log", body)
}

async fn audit_csv(
	State(state): State<AppState>,
	headers: HeaderMap,
	Query(filter): Query<AuditFilter>,
) -> Response {
	let session = match require(&state, &headers, Permission::ExportAudit) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let events = state
		.inner
		.store
		.lock()
		.expect("db")
		.search_audit(&AuditQuery {
			limit: 1000,
			decision: blank_to_none(&filter.decision),
			actor: blank_to_none(&filter.actor),
			kind: blank_to_none(&filter.kind),
			..AuditQuery::default()
		})
		.unwrap_or_default();
	let csv = magpie::audit::to_csv(&events);
	let _ = record_audit(
		&state,
		"audit",
		session_actor(&session),
		"",
		"",
		"",
		"allow",
		"Exported audit log CSV",
	);
	(
		[
			(header::CONTENT_TYPE, "text/csv; charset=utf-8"),
			(
				header::CONTENT_DISPOSITION,
				"attachment; filename=\"magpie-audit.csv\"",
			),
			(header::CACHE_CONTROL, "no-store"),
		],
		csv,
	)
		.into_response()
}

async fn approvals_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let docs = state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("approval")
		.unwrap_or_default();
	let today = Utc::now().date_naive();
	let default_expiry = (today + chrono::Duration::days(180))
		.format("%Y-%m-%d")
		.to_string();
	let mut rows = Vec::new();
	for doc in &docs {
		if !doc.active {
			continue;
		}
		let approval: Approval =
			serde_json::from_value(doc.body.clone()).unwrap_or_else(|_| placeholder_approval(&doc.id));
		let effective = magpie::approvals::effective_status(&approval, today);
		rows.push(vec![
			approval.name,
			format!("{:?}", approval.kind),
			approval.business_owner,
			approval.purpose,
			approval.classification,
			approval.expires_on,
			format!("{effective:?}"),
			format!("<form method=\"post\" action=\"/approvals/{}/approve\"><button type=\"submit\">Approve</button></form>", ui::esc(&doc.id)),
		]);
	}
	let body = format!(
		r#"<p>A request needs a business owner, a purpose, a data classification and an expiry. Approving it writes the tool into the allow list. The approver cannot be the person who submitted it. Anything that is still pending is denied.</p>
{}
<h2>New request</h2>
<form method="post" action="/approvals">
<label for="name">Name</label>
<input id="name" name="name" required>
<label for="kind">Kind</label>
<select id="kind" name="kind"><option value="tool">Tool</option><option value="model">Model</option><option value="mcpServer">MCP server</option></select>
<label for="business_owner">Business owner</label>
<input id="business_owner" name="business_owner" required>
<label for="purpose">Purpose</label>
<input id="purpose" name="purpose" required>
<label for="classification">Data classification</label>
<input id="classification" name="classification" value="OFFICIAL" required>
<label for="expires_on">Expiry</label>
<input id="expires_on" name="expires_on" value="{}" required>
<button type="submit">Queue request</button>
</form>
<p><a href="/use-cases.csv">Export use-case register (CSV)</a></p>"#,
		table_with_actions(
			&[
				"Name",
				"Kind",
				"Owner",
				"Purpose",
				"Classification",
				"Expiry",
				"Status",
				"Action"
			],
			&rows,
			&[7]
		),
		ui::esc(&default_expiry),
	);
	page(&state, &headers, "/approvals", "Approvals", body)
}

async fn approve(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	let session = match require(&state, &headers, Permission::Approve) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let store = state.inner.store.lock().expect("db");
	let Some(doc) = store.get_document("approval", &id).ok().flatten() else {
		return (StatusCode::NOT_FOUND, "No such approval").into_response();
	};
	let Ok(mut approval) = serde_json::from_value::<Approval>(doc.body.clone()) else {
		return (StatusCode::BAD_REQUEST, "The approval record is invalid.").into_response();
	};
	if !doc.active || approval.status != ApprovalStatus::Pending {
		return (
			StatusCode::CONFLICT,
			"Only an active pending request can be approved.",
		)
			.into_response();
	}
	if magpie::approvals::validate(&approval).is_err()
		|| chrono::NaiveDate::parse_from_str(&approval.expires_on, "%Y-%m-%d")
			.is_ok_and(|expiry| expiry < Utc::now().date_naive())
	{
		return (
			StatusCode::BAD_REQUEST,
			"Correct the request and expiry before approving it.",
		)
			.into_response();
	}
	let actor = session_actor(&session);
	if is_self_approval_item(&doc.updated_by, &approval.business_owner, &session) {
		return (
			StatusCode::FORBIDDEN,
			"You cannot approve your own request.",
		)
			.into_response();
	}
	approval.status = ApprovalStatus::Approved;
	let mut updated = doc;
	updated.body = serde_json::to_value(&approval).unwrap_or(json!({}));
	updated.revision += 1;
	updated.updated_by = actor.to_string();
	updated.updated_at = Utc::now().to_rfc3339();
	if store.put_document(&updated).is_err() {
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save approval.",
		)
			.into_response();
	}
	if approval.kind == ItemKind::Tool {
		let tool_rev = store
			.get_document("tool", &approval.name)
			.ok()
			.flatten()
			.map(|d| d.revision + 1)
			.unwrap_or(1);
		let _ = store.put_document(&Document {
			kind: "tool".into(),
			id: approval.name.clone(),
			body: json!({"server": "approved", "name": approval.name, "status": "approved", "classification": approval.classification}),
			revision: tool_rev,
			updated_at: Utc::now().to_rfc3339(),
			updated_by: actor.to_string(),
			active: true,
		});
	}
	drop(store);
	let approvals = load_approvals(&state);
	let cel = magpie::approvals::cel_for_approved_tools(&approvals, Utc::now().date_naive());
	let _ = save_revision(
		&state,
		"policy",
		"approved-tools",
		actor,
		json!({"cel": cel}),
		false,
	);
	let _ = record_approval_audit(&state, actor, &approval, "allow", "approved");
	Redirect::to("/approvals").into_response()
}

#[derive(Deserialize)]
struct ApprovalForm {
	name: String,
	kind: String,
	business_owner: String,
	purpose: String,
	classification: String,
	expires_on: String,
}

async fn approvals_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<ApprovalForm>,
) -> Response {
	let session = match require(&state, &headers, Permission::SubmitApproval) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let kind = match form.kind.as_str() {
		"model" => ItemKind::Model,
		"mcpServer" => ItemKind::McpServer,
		"tool" => ItemKind::Tool,
		_ => {
			return (
				StatusCode::BAD_REQUEST,
				"Choose model, tool or mcpServer for approval kind.",
			)
				.into_response();
		},
	};
	let name = form.name.trim().to_string();
	let business_owner = form.business_owner.trim().to_string();
	let purpose = form.purpose.trim().to_string();
	let classification = form.classification.trim().to_string();
	let expires_on = form.expires_on.trim().to_string();
	let actor = session_actor(&session);
	let use_case = magpie::register::UseCase::for_request(
		&name,
		&purpose,
		&business_owner,
		actor,
		&expires_on,
		Utc::now().date_naive(),
	);
	let approval = Approval {
		id: magpie::new_id(),
		kind,
		name,
		business_owner,
		purpose,
		classification,
		expires_on,
		status: ApprovalStatus::Pending,
		use_case,
	};
	if let Err(error) = magpie::approvals::validate(&approval) {
		return page(
			&state,
			&headers,
			"/approvals",
			"Approvals",
			format!("<p role=\"alert\">{}</p>", ui::esc(&error.to_string())),
		);
	}
	let id = approval.id.clone();
	if save_revision(
		&state,
		"approval",
		&id,
		actor,
		serde_json::to_value(&approval).unwrap_or(json!({})),
		false,
	)
	.is_err()
	{
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save the approval request.",
		)
			.into_response();
	}
	let _ = record_approval_audit(&state, actor, &approval, "allow", "queued");
	Redirect::to("/approvals").into_response()
}

async fn approve_revision(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	let session = match require(&state, &headers, Permission::Approve) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let actor = session_actor(&session);
	let store = state.inner.store.lock().expect("db");
	let Some(mut revision) = store.get_revision(&id).ok().flatten() else {
		return (StatusCode::NOT_FOUND, "No such revision").into_response();
	};
	if revision.status != magpie::change::RevisionStatus::Pending {
		return (
			StatusCode::CONFLICT,
			"Only a pending revision can be approved.",
		)
			.into_response();
	}
	if is_self_approval_item(&revision.actor, "", &session) {
		return (
			StatusCode::FORBIDDEN,
			"A different person must approve this change.",
		)
			.into_response();
	}
	if let Err(error) = magpie::change::approve(&mut revision, actor) {
		return (StatusCode::FORBIDDEN, error.to_string()).into_response();
	}
	let current = match store.get_document(&revision.kind, &revision.doc_id) {
		Ok(doc) => doc,
		Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
	};
	if current.as_ref().map(|d| &d.body).unwrap_or(&json!({})) != &revision.before
		|| current.as_ref().is_some_and(|d| {
			chrono::DateTime::parse_from_rfc3339(&d.updated_at)
				.map_or(true, |updated| updated > revision.created_at)
		}) {
		revision.status = magpie::change::RevisionStatus::Rejected;
		if store.update_revision(&revision).is_err() {
			return StatusCode::INTERNAL_SERVER_ERROR.into_response();
		}
		let _ = store.append_audit(&AuditEvent::new(
			"policy",
			actor,
			"",
			"",
			"",
			"reject",
			"Stale revision rejected; submit the change again against the current document.",
			json!({"revision":revision.id}),
		));
		return (
			StatusCode::CONFLICT,
			"The active document changed. This stale revision was rejected; submit the change again.",
		)
			.into_response();
	}
	let next_revision = current.as_ref().map(|doc| doc.revision + 1).unwrap_or(1);
	let document = Document {
		kind: revision.kind.clone(),
		id: revision.doc_id.clone(),
		body: revision.after.clone(),
		revision: next_revision,
		updated_at: Utc::now().to_rfc3339(),
		updated_by: actor.to_string(),
		active: true,
	};
	if store
		.save_changes(&[(revision.clone(), Some(document))])
		.is_err()
	{
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not activate the revision.",
		)
			.into_response();
	}
	drop(store);
	let _ = record_audit(
		&state,
		"policy",
		actor,
		"",
		&revision.doc_id,
		"",
		"allow",
		"revision approved",
	);
	Redirect::to("/policies").into_response()
}

async fn rollback_revision(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	let session = match session_from(&state, &headers) {
		Ok((session, _)) => session,
		Err(response) => return response,
	};
	let approval_required = second_person(&state);
	let store = state.inner.store.lock().expect("db");
	let Some(revision) = store.get_revision(&id).ok().flatten() else {
		return (StatusCode::NOT_FOUND, "No such revision").into_response();
	};
	let permission = match revision.kind.as_str() {
		"settings" | "kill" => Permission::ManageSettings,
		"dlp_rule" => Permission::EditDlp,
		"approval" => Permission::Approve,
		_ => Permission::EditPolicy,
	};
	if !store
		.access_control()
		.ok()
		.flatten()
		.is_some_and(|a| a.allows(&session, permission))
	{
		return (
			StatusCode::FORBIDDEN,
			"Your role cannot roll back this type of change.",
		)
			.into_response();
	}
	if revision.status != magpie::change::RevisionStatus::Active {
		return (
			StatusCode::CONFLICT,
			"Only an active revision can be rolled back.",
		)
			.into_response();
	}
	let current = match store.get_document(&revision.kind, &revision.doc_id) {
		Ok(Some(doc)) => doc,
		_ => {
			return (
				StatusCode::CONFLICT,
				"There is no active document to roll back.",
			)
				.into_response();
		},
	};
	if !current.active || current.body != revision.after {
		return (
			StatusCode::CONFLICT,
			"Only the current document can be rolled back.",
		)
			.into_response();
	}
	let history = match store.list_revisions(&revision.kind, &revision.doc_id) {
		Ok(history) => history,
		Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
	};
	if history
		.iter()
		.rev()
		.find(|r| r.status == magpie::change::RevisionStatus::Active)
		.is_none_or(|latest| latest.id != revision.id)
	{
		return (
			StatusCode::CONFLICT,
			"Only the latest active revision can be rolled back.",
		)
			.into_response();
	}
	let actor = session_actor(&session);
	// A rollback is a new change and follows the same second-person gate.
	if save_revision_in_store(
		&store,
		&revision.kind,
		&revision.doc_id,
		actor,
		revision.before.clone(),
		(revision.kind != "kill" && approval_required) || revision.kind == "approval",
	)
	.is_err()
	{
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save rollback.",
		)
			.into_response();
	}
	drop(store);
	let _ = record_audit(
		&state,
		"policy",
		actor,
		"",
		&revision.doc_id,
		"",
		"allow",
		"rollback change saved",
	);
	Redirect::to("/policies").into_response()
}

async fn settings_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let settings_disabled = if require(&state, &headers, Permission::ManageSettings).is_ok() {
		""
	} else {
		"disabled"
	};
	let mode_disabled = if require(&state, &headers, Permission::ChangeEnforcement).is_ok() {
		""
	} else {
		"disabled"
	};
	let settings = load_settings(&state);
	let body = format!(
		r#"<h2>Enforcement</h2>
<p>Organisation default: <strong>{}</strong></p>
<form method="post" action="/settings/guardrail-mode">
<label for="guardrail_mode">Guardrail mode</label>
<select id="guardrail_mode" name="mode" aria-describedby="guardrail-mode-help" {}>
<option value="log-only" {}>Log-only: record findings and allow traffic unchanged</option>
<option value="enforce" {}>Enforcement: apply policy actions</option>
</select>
<p id="guardrail-mode-help">This is the fallback for people who are not in a group with its own setting, and for requests that do not name a person. It does not have to change everyone at once. Use the group settings below to enforce one group and leave the rest on trial. Log-only also makes kill switches log-only for people still on the trial. Authentication stays required.</p>
<button type="submit" {}>Apply mode</button>
</form>
<p id="cohort-slot"></p>
<p>Changing the organisation default requires the Change enforcement mode permission. It takes effect on the next request and is audited. Policy edits below retain their existing approval process.</p>
<h2>Policy settings</h2>
<form method="post" action="/settings"><fieldset {}><legend>Policy settings and kill switches</legend>
<label for="sovereign">Sovereign mode</label>
<select id="sovereign" name="sovereign"><option value="true" {}>On</option><option value="false" {}>Off</option></select>
<label for="telemetry">Telemetry and phone-home</label>
<select id="telemetry" name="telemetry"><option value="false" {}>Off</option><option value="true" {}>On</option></select>
<label for="presidio">Presidio analyser URL</label>
<input id="presidio" name="presidio" value="{}" placeholder="Leave empty to stay local">
<label for="retention">Audit retention (days)</label>
<input id="retention" name="retention" value="{}">
<label for="kill_global">Global kill switch</label>
<select id="kill_global" name="kill_global"><option value="false" {}>Off</option><option value="true" {}>On</option></select>
<label for="kill_agent">Per-agent kill switch</label>
<input id="kill_agent" name="kill_agent" value="{}" placeholder="agent id, or leave empty">
<button type="submit">Save settings</button>
</fieldset></form>
<p>The kill switch is written immediately. Other settings wait for a second person when that control is on.</p>
<p>Break-glass is {}.</p>
<p>SAML 2.0 is not enabled.</p>
<p>Presidio, when configured, uses ghcr.io/data-privacy-stack images. Microsoft's registry is not used.</p>
<p>Prompt injection can call a webhook or a model you host. Llama Prompt Guard 2 weights are not included. They are under the Llama 4 Community License.</p>"#,
		settings.guardrail_mode.as_str(),
		mode_disabled,
		selected(settings.guardrail_mode == guardrail::Mode::LogOnly),
		selected(settings.guardrail_mode == guardrail::Mode::Enforce),
		mode_disabled,
		settings_disabled,
		selected(settings.sovereign_mode),
		selected(!settings.sovereign_mode),
		selected(!settings.telemetry_enabled),
		selected(settings.telemetry_enabled),
		ui::esc(&settings.presidio_analyzer_url),
		settings.retention_days,
		selected(!settings.kill_global),
		selected(settings.kill_global),
		ui::esc(&settings.kill_agents),
		if state.inner.config.break_glass.enabled {
			"enabled and audited"
		} else {
			"disabled"
		}
	);
	let body = body.replacen(
		"<p id=\"cohort-slot\"></p>",
		&access::enforcement_forms(&state, &headers),
		1,
	);
	let body = format!("{body}{}", pending_html(&state));
	page(&state, &headers, "/settings", "Settings", body)
}

async fn guardrail_mode_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
	if let Err(response) = require(&state, &headers, Permission::ReadSettings) {
		return response;
	}
	Json(json!({"mode": load_settings(&state).guardrail_mode})).into_response()
}

#[derive(Deserialize)]
struct GuardrailModeForm {
	mode: String,
}

async fn guardrail_mode_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<GuardrailModeForm>,
) -> Response {
	let session = match require(&state, &headers, Permission::ChangeEnforcement) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let mode = match form.mode.parse::<guardrail::Mode>() {
		Ok(mode) => mode,
		Err(_) => return (StatusCode::BAD_REQUEST, "Choose log-only or enforce.").into_response(),
	};
	let result = state
		.inner
		.store
		.lock()
		.expect("db")
		.set_guardrail_mode(mode, session_actor(&session));
	match result {
		Ok(()) => Redirect::to("/settings").into_response(),
		Err(_) => (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save the mode. No change was applied.",
		)
			.into_response(),
	}
}

#[derive(Deserialize)]
struct SettingsForm {
	sovereign: String,
	telemetry: String,
	presidio: String,
	retention: u32,
	#[serde(default)]
	kill_global: String,
	#[serde(default)]
	kill_agent: String,
}

async fn settings_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	Form(form): Form<SettingsForm>,
) -> Response {
	let session = match require(&state, &headers, Permission::ManageSettings) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let presidio = form.presidio.trim().to_string();
	if !presidio.is_empty()
		&& let Err(msg) = validate_http_url(&presidio)
	{
		return (
			StatusCode::BAD_REQUEST,
			format!("Presidio analyser URL is invalid: {msg}"),
		)
			.into_response();
	}
	if form.retention == 0 || form.retention > 3650 {
		return (
			StatusCode::BAD_REQUEST,
			"Audit retention must be between 1 and 3650 days.",
		)
			.into_response();
	}
	let parse_bool = |raw: &str, allow_empty: bool, label: &str| -> Result<bool, String> {
		match raw.trim() {
			"true" => Ok(true),
			"false" => Ok(false),
			"" if allow_empty => Ok(false),
			_ => Err(format!("{label} must be true or false.")),
		}
	};
	let sovereign = match parse_bool(&form.sovereign, false, "Sovereign mode") {
		Ok(v) => v,
		Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
	};
	let telemetry = match parse_bool(&form.telemetry, false, "Telemetry") {
		Ok(v) => v,
		Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
	};
	let kill_global = match parse_bool(&form.kill_global, true, "Global kill switch") {
		Ok(v) => v,
		Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
	};
	let actor = session_actor(&session);
	let mut agents = form
		.kill_agent
		.split(',')
		.map(str::trim)
		.filter(|item| !item.is_empty())
		.map(str::to_string)
		.collect::<Vec<_>>();
	agents.sort();
	agents.dedup();
	if agents.len() > 64
		|| agents
			.iter()
			.any(|a| a.len() > 128 || a.chars().any(char::is_control))
	{
		return (
			StatusCode::BAD_REQUEST,
			"Provide at most 64 agent IDs, each 128 characters or fewer without control characters.",
		)
			.into_response();
	}
	let kill = KillSwitch {
		global: kill_global,
		agents,
	};
	if save_revision(
		&state,
		"kill",
		"global",
		actor,
		serde_json::to_value(&kill).unwrap_or(json!({})),
		false,
	)
	.is_err()
	{
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save kill switch settings.",
		)
			.into_response();
	}
	let current = load_settings(&state);
	let body = json!({
		"sovereignMode": sovereign,
		"telemetryEnabled": telemetry,
		"presidioAnalyzerUrl": presidio,
		"capturePayloads": current.capture_payloads,
		"retentionDays": form.retention,
		"requireApproval": current.require_approval,
		"approvedProtected": current.approved_protected
	});
	if save_revision(
		&state,
		"settings",
		"global",
		actor,
		body,
		current.require_approval,
	)
	.is_err()
	{
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save policy settings.",
		)
			.into_response();
	}
	let _ = record_audit(
		&state,
		"policy",
		actor,
		"",
		"",
		"",
		"allow",
		"settings updated",
	);
	Redirect::to("/settings").into_response()
}

async fn use_cases_csv(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let session = match require(&state, &headers, Permission::ExportPolicy) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let docs = state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("approval")
		.unwrap_or_default();
	let cases = docs
		.iter()
		.filter(|doc| doc.active)
		.filter_map(|doc| serde_json::from_value::<Approval>(doc.body.clone()).ok())
		.map(|approval| approval.use_case)
		.collect::<Vec<_>>();
	let _ = record_audit(
		&state,
		"audit",
		session_actor(&session),
		"",
		"",
		"",
		"allow",
		"Exported AI use-case register CSV",
	);
	(
		[
			(header::CONTENT_TYPE, "text/csv; charset=utf-8"),
			(
				header::CONTENT_DISPOSITION,
				"attachment; filename=\"use-cases.csv\"",
			),
			(header::CACHE_CONTROL, "no-store"),
		],
		register::to_csv(&cases),
	)
		.into_response()
}

async fn use_cases_import(
	State(state): State<AppState>,
	headers: HeaderMap,
	body: String,
) -> Response {
	let session = match require(&state, &headers, Permission::ImportPolicy) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let cases = match register::from_csv(&body) {
		Ok(cases) => cases,
		Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
	};
	if cases.is_empty() || cases.len() > 500 {
		return (
			StatusCode::BAD_REQUEST,
			"Import between 1 and 500 use-case rows per request.",
		)
			.into_response();
	}
	let default_expiry = (Utc::now().date_naive() + chrono::Duration::days(180))
		.format("%Y-%m-%d")
		.to_string();
	let mut approvals = Vec::with_capacity(cases.len());
	for case in cases {
		let approval = Approval {
			id: magpie::new_id(),
			kind: ItemKind::Tool,
			name: case.name.clone(),
			business_owner: case.owner_name.clone(),
			purpose: case.description.clone(),
			classification: "OFFICIAL".into(),
			expires_on: if case.next_review.trim().is_empty() {
				default_expiry.clone()
			} else {
				case.next_review.trim().to_string()
			},
			status: ApprovalStatus::Pending,
			use_case: case,
		};
		if let Err(error) = magpie::approvals::validate(&approval) {
			return (StatusCode::BAD_REQUEST, error.to_string()).into_response();
		}
		approvals.push(approval);
	}
	let actor = session_actor(&session);
	let now = Utc::now();
	let now_rfc3339 = now.to_rfc3339();
	let changes: Vec<_> = approvals
		.into_iter()
		.map(|approval| {
			let body = serde_json::to_value(&approval).unwrap_or(json!({}));
			let revision = magpie::change::propose(
				"approval",
				&approval.id,
				actor,
				json!({}),
				body.clone(),
				false,
				now,
			);
			let document = Document {
				kind: "approval".into(),
				id: approval.id,
				body,
				revision: 1,
				updated_at: now_rfc3339.clone(),
				updated_by: actor.to_string(),
				active: true,
			};
			(revision, Some(document))
		})
		.collect();
	if state
		.inner
		.store
		.lock()
		.expect("db")
		.save_changes(&changes)
		.is_err()
	{
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save imported use-case approvals. No changes were applied.",
		)
			.into_response();
	}
	let _ = record_audit(
		&state,
		"approval",
		actor,
		"",
		"",
		"",
		"allow",
		"use-case register imported",
	);
	StatusCode::NO_CONTENT.into_response()
}

async fn export_docs(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let session = match require(&state, &headers, Permission::ExportPolicy) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let mut docs = state
		.inner
		.store
		.lock()
		.expect("db")
		.export_documents()
		.unwrap_or_default();
	docs.retain(|doc| {
		doc.active
			&& matches!(
				doc.kind.as_str(),
				"policy" | "dlp_rule" | "approval" | "provider" | "agent" | "argument_rule"
			)
	});
	let _ = record_audit(
		&state,
		"audit",
		session_actor(&session),
		"",
		"",
		"",
		"allow",
		"Exported policy bundle JSON",
	);
	Json(json!({"example": state.inner.config.demo, "documents": docs})).into_response()
}

async fn import_docs(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(body): Json<Value>,
) -> Response {
	let session = match require(&state, &headers, Permission::ImportPolicy) {
		Ok(session) => session,
		Err(response) => return response,
	};
	let Some(items) = body.get("documents").and_then(|value| value.as_array()) else {
		return (StatusCode::BAD_REQUEST, "expected documents").into_response();
	};
	if items.len() > 500 {
		return (
			StatusCode::BAD_REQUEST,
			"Import at most 500 documents per request.",
		)
			.into_response();
	}
	if items.iter().any(|item| {
		!matches!(
			item.get("kind").and_then(Value::as_str),
			Some("policy" | "dlp_rule" | "approval" | "provider" | "agent" | "argument_rule")
		)
	}) {
		return (
			StatusCode::BAD_REQUEST,
			"Only policy, DLP, approval, provider, agent and argument-rule documents can be imported.",
		)
			.into_response();
	}
	let approval_required = second_person(&state);
	let mut documents = Vec::new();
	let mut keys = std::collections::BTreeSet::new();
	for item in items {
		let Ok(mut document) = serde_json::from_value::<Document>(item.clone()) else {
			return (
				StatusCode::BAD_REQUEST,
				"Every imported document must be valid.",
			)
				.into_response();
		};
		if document.id.trim().is_empty()
			|| !document.active
			|| !document.body.is_object()
			|| !keys.insert((document.kind.clone(), document.id.clone()))
		{
			return (
				StatusCode::BAD_REQUEST,
				"Import active documents with unique, non-empty IDs and object bodies.",
			)
				.into_response();
		}
		if document.kind == "approval" {
			let Ok(mut approval) = serde_json::from_value::<Approval>(document.body.clone()) else {
				return (StatusCode::BAD_REQUEST, "Invalid approval document.").into_response();
			};
			if approval.id != document.id || magpie::approvals::validate(&approval).is_err() {
				return (StatusCode::BAD_REQUEST, "Invalid approval fields or ID.").into_response();
			}
			// An imported status or author must never grant approval on its own.
			approval.status = ApprovalStatus::Pending;
			document.body = json!(approval);
		} else if document.kind == "dlp_rule" {
			let Ok(rule) = serde_json::from_value::<DlpRule>(document.body.clone()) else {
				return (StatusCode::BAD_REQUEST, "Invalid DLP rule.").into_response();
			};
			if rule.id != document.id || rule.id != format!("default-{}", dlp::kind_name(rule.kind)) {
				return (
					StatusCode::BAD_REQUEST,
					"DLP rules must use their detector's canonical ID.",
				)
					.into_response();
			}
			if !rule.exceptions.is_empty()
				&& matches!(rule.kind, dlp::HitKind::Marking | dlp::HitKind::Caveat)
			{
				return (
					StatusCode::BAD_REQUEST,
					"Exact exceptions are not supported for protective markings or caveats.",
				)
					.into_response();
			}
			if rule.exceptions.len() > 32
				|| rule.exceptions.iter().any(|exc| {
					exc.id.trim().is_empty()
						|| exc.id.len() > 128
						|| exc.id.chars().any(char::is_control)
						|| exc.label.trim().is_empty()
						|| exc.label.len() > 80
						|| exc.label.chars().any(char::is_control)
						|| exc.fingerprint.trim().is_empty()
						|| exc.fingerprint.len() > 128
						|| exc.fingerprint.chars().any(char::is_control)
				}) {
				return (
					StatusCode::BAD_REQUEST,
					"Invalid DLP rule exceptions (at most 32 per detector, valid IDs, labels and fingerprints required).",
				)
					.into_response();
			}
		} else if document.kind == "argument_rule"
			&& serde_json::from_value::<ArgumentRule>(document.body.clone()).is_err()
		{
			return (StatusCode::BAD_REQUEST, "Invalid argument rule.").into_response();
		} else if document.kind == "policy" {
			let Some(cel) = document.body.get("cel").and_then(Value::as_str) else {
				return (
					StatusCode::BAD_REQUEST,
					"Policy documents must include a CEL string.",
				)
					.into_response();
			};
			if cel.trim().is_empty() || cel.len() > 16_384 {
				return (
					StatusCode::BAD_REQUEST,
					"Policy document CEL expression must be non-empty and at most 16 KB.",
				)
					.into_response();
			}
			let tested =
				magpie::policy::test_expression(cel, &json!({"mcp": {"tool": {"name": "example_search"}}}));
			if !tested.compiled {
				return (
					StatusCode::BAD_REQUEST,
					"Policy document CEL expression did not compile.",
				)
					.into_response();
			}
		} else if document.kind == "provider"
			&& (!document
				.body
				.get("name")
				.and_then(Value::as_str)
				.is_some_and(|name| !name.trim().is_empty())
				|| !document
					.body
					.get("region")
					.and_then(Value::as_str)
					.is_some_and(|region| !region.trim().is_empty()))
		{
			return (
				StatusCode::BAD_REQUEST,
				"Provider documents must include non-empty name and region fields.",
			)
				.into_response();
		}
		documents.push(document);
	}
	let store = state.inner.store.lock().expect("db");
	let pending = match store.list_pending_revisions() {
		Ok(pending) => pending,
		Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
	};
	let mut changes = Vec::new();
	for mut document in documents {
		if pending
			.iter()
			.any(|r| r.kind == document.kind && r.doc_id == document.id)
		{
			return (
				StatusCode::CONFLICT,
				"An imported document already has a pending change.",
			)
				.into_response();
		}
		let current = match store.get_document(&document.kind, &document.id) {
			Ok(current) => current,
			Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
		};
		let actor = session_actor(&session);
		document.revision = current.as_ref().map(|d| d.revision + 1).unwrap_or(1);
		document.updated_by = actor.to_string();
		document.updated_at = Utc::now().to_rfc3339();
		let revision = magpie::change::propose(
			&document.kind,
			&document.id,
			actor,
			current.map(|d| d.body).unwrap_or(json!({})),
			document.body.clone(),
			approval_required && document.kind != "approval",
			Utc::now(),
		);
		let active = revision.status == magpie::change::RevisionStatus::Active;
		changes.push((revision, active.then_some(document)));
	}
	if store.save_changes(&changes).is_err() {
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not import the documents. No changes were applied.",
		)
			.into_response();
	}
	drop(store);
	let _ = record_audit(
		&state,
		"policy",
		session_actor(&session),
		"",
		"",
		"",
		"allow",
		"gitops import",
	);
	StatusCode::NO_CONTENT.into_response()
}

async fn guard_request(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(body): Json<PromptWebhook>,
) -> Response {
	let text = guardrail::join_messages(&body.body.messages);
	let outcome = run_decision(&state, &headers, &text, Phase::Request, None).await;
	Json(guardrail::webhook_response(
		&outcome,
		&body.body.messages,
		false,
	))
	.into_response()
}

async fn guard_response(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(body): Json<ResponseWebhook>,
) -> Response {
	let messages: Vec<WebhookMessage> = body
		.body
		.choices
		.into_iter()
		.map(|choice| choice.message)
		.collect();
	let text = guardrail::join_messages(&messages);
	let outcome = run_decision(&state, &headers, &text, Phase::Response, None).await;
	Json(guardrail::webhook_response(&outcome, &messages, true)).into_response()
}

fn parse_mcp_header(field: &str, value: &str) -> Result<header::HeaderValue, (StatusCode, String)> {
	if value.chars().any(|c| c.is_control()) {
		return Err((
			StatusCode::BAD_REQUEST,
			format!("Invalid control character in {field}."),
		));
	}
	header::HeaderValue::from_str(value).map_err(|_| {
		(
			StatusCode::BAD_REQUEST,
			format!("Invalid header characters in {field}."),
		)
	})
}

async fn mcp_check(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(body): Json<McpCheckRequest>,
) -> Response {
	let phase = match body.phase.trim().to_ascii_lowercase().as_str() {
		"" | "request" => Phase::Request,
		"response" => Phase::Response,
		_ => {
			return (
				StatusCode::BAD_REQUEST,
				"Phase must be request or response.",
			)
				.into_response();
		},
	};
	let text = body
		.result_text
		.clone()
		.unwrap_or_else(|| body.arguments.clone().unwrap_or(json!({})).to_string());
	let mut extra = HeaderMap::new();
	let agent_hdr = match parse_mcp_header("agentId", &body.agent_id) {
		Ok(value) => value,
		Err(err) => return err.into_response(),
	};
	extra.insert("x-magpie-agent", agent_hdr);
	if let Some(tool) = &body.tool {
		match parse_mcp_header("tool", tool) {
			Ok(value) => {
				extra.insert("x-magpie-tool", value);
			},
			Err(err) => return err.into_response(),
		}
	}
	if let Some(model) = &body.model {
		match parse_mcp_header("model", model) {
			Ok(value) => {
				extra.insert("x-magpie-model", value);
			},
			Err(err) => return err.into_response(),
		}
	}
	match parse_mcp_header("destinationRegion", &body.destination_region) {
		Ok(value) => {
			extra.insert("x-magpie-region", value);
		},
		Err(err) => return err.into_response(),
	}
	match parse_mcp_header("destinationName", &body.destination_name) {
		Ok(value) => {
			extra.insert("x-magpie-destination", value);
		},
		Err(err) => return err.into_response(),
	}
	match parse_mcp_header("actor", &body.actor) {
		Ok(value) => {
			extra.insert("x-magpie-actor", value);
		},
		Err(err) => return err.into_response(),
	}
	for value in headers.get_all("x-magpie-marking") {
		extra.append("x-magpie-marking", value.clone());
	}
	for value in headers.get_all("x-magpie-caveat") {
		extra.append("x-magpie-caveat", value.clone());
	}
	for value in headers.get_all("x-magpie-groups") {
		extra.append("x-magpie-groups", value.clone());
	}
	copy_correlation(&headers, &mut extra);
	let outcome = run_decision(&state, &extra, &text, phase, body.arguments.as_ref()).await;
	Json(guardrail::mcp_response(&outcome)).into_response()
}

async fn run_decision(
	state: &AppState,
	headers: &HeaderMap,
	text: &str,
	phase: Phase,
	arguments: Option<&Value>,
) -> magpie::guardrail::Outcome {
	run_decision_recorded(state, headers, text, phase, arguments, true).await
}

async fn run_decision_recorded(
	state: &AppState,
	headers: &HeaderMap,
	text: &str,
	phase: Phase,
	arguments: Option<&Value>,
	record_all: bool,
) -> magpie::guardrail::Outcome {
	let settings = load_settings(state);
	let rules = load_rules(state);
	let presidio = if settings.presidio_analyzer_url.is_empty()
		|| !dlp::detector_enabled(&rules, dlp::HitKind::Presidio)
	{
		Vec::new()
	} else {
		match fetch_presidio(
			&state.inner.gateway_client,
			&settings.presidio_analyzer_url,
			text,
		)
		.await
		{
			Ok(entities) => entities,
			Err(error) => {
				let actor = header_str(headers, "x-magpie-actor").unwrap_or("gateway");
				let _ = record_audit(
					state,
					"dlp",
					actor,
					"",
					"",
					"",
					"log",
					&format!("Presidio did not respond ({error}). In-process recognisers still ran."),
				);
				Vec::new()
			},
		}
	};
	let approvals = load_approvals(state);
	let kill = load_kill(state);
	let metadata = metadata_from(headers);
	let tool = header_str(headers, "x-magpie-tool");
	let model = header_str(headers, "x-magpie-model");
	let actor = header_str(headers, "x-magpie-actor").unwrap_or("gateway");
	let presented = presented_groups(headers);
	let (mode, source) = effective_guardrail_mode(state, settings.guardrail_mode, actor, &presented);
	let input = Inspect {
		text,
		metadata: &metadata,
		agent_id: header_str(headers, "x-magpie-agent").unwrap_or("unknown"),
		tool,
		model,
		destination_region: header_str(headers, "x-magpie-region").unwrap_or(""),
		destination_name: header_str(headers, "x-magpie-destination").unwrap_or("unknown"),
		arguments,
		phase,
		now: Utc::now(),
		actor,
	};
	let argument_rules = load_argument_rules(state);
	let policy = PolicySet {
		mode,
		rules: &rules,
		approvals: &approvals,
		approved_protected: &settings.approved_protected,
		sovereign_mode: settings.sovereign_mode,
		kill: &kill,
		limiter: Some(&state.inner.limiter),
		argument_rules: &argument_rules,
		presidio: &presidio,
		token_key: state.inner.config.session_secret.as_bytes(),
		scan_injection: phase == Phase::Response || tool.is_some(),
		extra_injection: &[],
	};
	let mut outcome = guardrail::decide(&input, &policy);
	outcome.audit.detail["organisationMode"] = json!(settings.guardrail_mode.as_str());
	outcome.audit.detail["enforcementSource"] = json!(source);
	outcome.audit.telemetry = telemetry_from(headers);
	if record_all {
		let _ = state
			.inner
			.store
			.lock()
			.expect("db")
			.append_audit(&outcome.audit);
	}
	outcome
}

async fn fetch_presidio(
	client: &reqwest::Client,
	url: &str,
	text: &str,
) -> Result<Vec<PresidioEntity>, String> {
	let response = client
		.post(url)
		.timeout(Duration::from_secs(2))
		.json(&presidio::analyzer_request(text))
		.send()
		.await
		.map_err(|error| {
			if error.is_timeout() {
				"timeout".to_string()
			} else if error.is_connect() {
				"connection failed".to_string()
			} else {
				"request failed".to_string()
			}
		})?;
	if !response.status().is_success() {
		return Err(format!("HTTP {}", response.status().as_u16()));
	}
	let bytes = read_body_limited(response, 2 * 1024 * 1024)
		.await
		.map_err(|_| "response unreadable or too large".to_string())?;
	let body = String::from_utf8(bytes).map_err(|_| "non-UTF-8 response".to_string())?;
	presidio::parse_analyzer_response(&body).map_err(|_| "invalid analyser response".to_string())
}

/// Guardrail and MCP check calls come from the proxy, which sends the shared token.
async fn webhook_auth(
	State(state): State<AppState>,
	request: axum::extract::Request,
	next: axum::middleware::Next,
) -> Response {
	let expected = &state.inner.config.webhook_token;
	if !expected.is_empty() {
		let mut values = request.headers().get_all("x-magpie-webhook-token").iter();
		let presented = match (values.next(), values.next()) {
			(Some(first), None) => first.to_str().unwrap_or(""),
			_ => "",
		};
		if !identity::constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
			return (StatusCode::UNAUTHORIZED, "webhook token required").into_response();
		}
	}
	next.run(request).await
}

pub(crate) fn single_bearer_token(headers: &HeaderMap) -> Option<&str> {
	let mut values = headers.get_all(header::AUTHORIZATION).iter();
	let first = values.next()?;
	if values.next().is_some() {
		return None;
	}
	first
		.to_str()
		.ok()
		.and_then(|value| value.trim().split_once([' ', '\t']))
		.filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
		.map(|(_, token)| token.trim())
		.filter(|token| !token.is_empty())
}

#[allow(clippy::result_large_err)]
fn scim_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
	let presented = single_bearer_token(headers);
	let active_token = state
		.inner
		.store
		.lock()
		.expect("db")
		.scim_token_override()
		.ok()
		.flatten()
		.unwrap_or_else(|| state.inner.config.scim_token.clone());
	if active_token.is_empty()
		|| !identity::constant_time_eq(presented.unwrap_or("").as_bytes(), active_token.as_bytes())
	{
		return Err(scim_error(
			StatusCode::UNAUTHORIZED,
			"SCIM bearer token required.",
		));
	}
	Ok(())
}

async fn scim_config(State(state): State<AppState>, headers: HeaderMap) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	Json(scim::service_provider_config()).into_response()
}

#[derive(Deserialize)]
struct ScimQuery {
	#[serde(default)]
	filter: String,
	#[serde(default, rename = "startIndex")]
	start_index: usize,
	#[serde(default)]
	count: usize,
}

async fn scim_list_users(
	State(state): State<AppState>,
	headers: HeaderMap,
	Query(query): Query<ScimQuery>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let filter = if query.filter.is_empty() {
		headers
			.get("x-scim-filter")
			.and_then(|value| value.to_str().ok())
			.map(str::to_string)
	} else {
		Some(query.filter)
	};
	let start = if query.start_index == 0 {
		1
	} else {
		query.start_index
	};
	let count = if query.count == 0 { 100 } else { query.count };
	Json(
		state
			.inner
			.directory
			.lock()
			.expect("scim")
			.list_users(filter.as_deref(), start, count),
	)
	.into_response()
}

fn scim_error(status: StatusCode, detail: impl Into<String>) -> Response {
	(
		status,
		Json(json!({
			"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
			"status": status.as_u16().to_string(),
			"detail": detail.into(),
		})),
	)
		.into_response()
}

fn scim_err_response(error: magpie::Error) -> Response {
	let msg = error.to_string();
	let status = if msg.contains("already exists") {
		StatusCode::CONFLICT
	} else if msg.contains("not found") {
		StatusCode::NOT_FOUND
	} else {
		StatusCode::BAD_REQUEST
	};
	scim_error(status, msg)
}

async fn scim_create_user(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(body): Json<Value>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	match dir.create_user(body) {
		Ok(user) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM user.",
				);
			}
			let _ = store.sync_scim_user_lifecycle(&user, false);
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM user created.",
				json!({"scimUserId": user["id"], "userName": user["userName"]}),
			));
			(StatusCode::CREATED, Json(user)).into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

async fn scim_get_user(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	match state
		.inner
		.directory
		.lock()
		.expect("scim")
		.get_user(&id)
		.cloned()
	{
		Some(user) => Json(user).into_response(),
		None => scim_error(StatusCode::NOT_FOUND, "User not found."),
	}
}

async fn scim_replace_user(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
	Json(body): Json<Value>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	let previous = dir.get_user(&id).cloned();
	match dir.replace_user(&id, body) {
		Ok(user) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM user replacement.",
				);
			}
			let _ = store.sync_scim_user_lifecycle(&user, false);
			if user.get("active").and_then(Value::as_bool) == Some(false)
				&& let Some(prev) = previous
			{
				let _ = store.sync_scim_user_lifecycle(&prev, true);
			}
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM user replaced.",
				json!({"scimUserId": user["id"], "userName": user["userName"], "active": user["active"]}),
			));
			Json(user).into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

async fn scim_patch_user(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
	Json(body): Json<Value>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	let previous = dir.get_user(&id).cloned();
	match dir.patch_user(&id, &body) {
		Ok(user) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM user update.",
				);
			}
			let _ = store.sync_scim_user_lifecycle(&user, false);
			if user.get("active").and_then(Value::as_bool) == Some(false)
				&& let Some(prev) = previous
			{
				let _ = store.sync_scim_user_lifecycle(&prev, true);
			}
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM user updated.",
				json!({"scimUserId": user["id"], "active": user["active"]}),
			));
			Json(user).into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

async fn scim_delete_user(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	let existing = dir.get_user(&id).cloned();
	match dir.delete_user(&id) {
		Ok(()) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM user deletion.",
				);
			}
			if let Some(user) = existing {
				let _ = store.sync_scim_user_lifecycle(&user, true);
			}
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM user deleted.",
				json!({"scimUserId": id}),
			));
			StatusCode::NO_CONTENT.into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

async fn scim_list_groups(
	State(state): State<AppState>,
	headers: HeaderMap,
	Query(query): Query<ScimQuery>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let filter = if query.filter.is_empty() {
		headers
			.get("x-scim-filter")
			.and_then(|value| value.to_str().ok())
			.map(str::to_string)
	} else {
		Some(query.filter)
	};
	let start = if query.start_index == 0 {
		1
	} else {
		query.start_index
	};
	let count = if query.count == 0 { 100 } else { query.count };
	Json(
		state
			.inner
			.directory
			.lock()
			.expect("scim")
			.list_groups_filtered(filter.as_deref(), start, count),
	)
	.into_response()
}

async fn scim_create_group(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(body): Json<Value>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	match dir.create_group(body) {
		Ok(group) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM group.",
				);
			}
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM group created.",
				json!({"scimGroupId": group["id"], "displayName": group["displayName"]}),
			));
			(StatusCode::CREATED, Json(group)).into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

async fn scim_get_group(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	match state
		.inner
		.directory
		.lock()
		.expect("scim")
		.get_group(&id)
		.cloned()
	{
		Some(group) => Json(group).into_response(),
		None => scim_error(StatusCode::NOT_FOUND, "Group not found."),
	}
}

async fn scim_replace_group(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
	Json(body): Json<Value>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	match dir.replace_group(&id, body) {
		Ok(group) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM group replacement.",
				);
			}
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM group replaced.",
				json!({"scimGroupId": group["id"], "displayName": group["displayName"]}),
			));
			Json(group).into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

async fn scim_patch_group(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
	Json(body): Json<Value>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	match dir.patch_group(&id, &body) {
		Ok(group) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM group update.",
				);
			}
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM group updated.",
				json!({"scimGroupId": group["id"], "displayName": group["displayName"]}),
			));
			Json(group).into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

async fn scim_delete_group(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	if let Err(response) = scim_auth(&state, &headers) {
		return response;
	}
	let mut dir = state.inner.directory.lock().expect("scim");
	match dir.delete_group(&id) {
		Ok(()) => {
			let store = state.inner.store.lock().expect("db");
			if store.save_scim_directory(&dir).is_err() {
				if let Ok(reloaded) = store.load_scim_directory() {
					*dir = reloaded;
				}
				return scim_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"Could not persist SCIM group deletion.",
				);
			}
			let _ = store.append_audit(&AuditEvent::new(
				"access",
				"scim-provisioning",
				"",
				"",
				"",
				"allow",
				"SCIM group deleted.",
				json!({"scimGroupId": id}),
			));
			StatusCode::NO_CONTENT.into_response()
		},
		Err(error) => scim_err_response(error),
	}
}

#[derive(Clone)]
struct Settings {
	guardrail_mode: guardrail::Mode,
	sovereign_mode: bool,
	telemetry_enabled: bool,
	presidio_analyzer_url: String,
	capture_payloads: bool,
	retention_days: u32,
	approved_protected: Vec<String>,
	require_approval: bool,
	kill_global: bool,
	kill_agents: String,
}

fn load_settings(state: &AppState) -> Settings {
	let store = state.inner.store.lock().expect("db");
	let guardrail_mode = store.guardrail_mode().ok().flatten().unwrap_or_default();
	let body = store
		.get_document("settings", "global")
		.ok()
		.flatten()
		.map(|doc| doc.body)
		.unwrap_or_else(|| json!({}));
	let kill: KillSwitch = store
		.get_document("kill", "global")
		.ok()
		.flatten()
		.and_then(|doc| serde_json::from_value(doc.body).ok())
		.unwrap_or_default();
	drop(store);
	Settings {
		guardrail_mode,
		sovereign_mode: body
			.get("sovereignMode")
			.and_then(|value| value.as_bool())
			.unwrap_or(true),
		telemetry_enabled: body
			.get("telemetryEnabled")
			.and_then(|value| value.as_bool())
			.unwrap_or(false),
		presidio_analyzer_url: body
			.get("presidioAnalyzerUrl")
			.and_then(|value| value.as_str())
			.unwrap_or("")
			.to_string(),
		capture_payloads: body
			.get("capturePayloads")
			.and_then(|value| value.as_bool())
			.unwrap_or(false),
		retention_days: body
			.get("retentionDays")
			.and_then(|value| value.as_u64())
			.unwrap_or(365) as u32,
		approved_protected: body
			.get("approvedProtected")
			.and_then(|value| value.as_array())
			.map(|items| {
				items
					.iter()
					.filter_map(|item| item.as_str().map(str::to_string))
					.collect()
			})
			.unwrap_or_default(),
		require_approval: body
			.get("requireApproval")
			.and_then(|value| value.as_bool())
			.unwrap_or(true),
		kill_global: kill.global,
		kill_agents: kill.agents.join(", "),
	}
}

fn cohort_names(state: &AppState) -> (Vec<String>, Vec<String>) {
	let store = state.inner.store.lock().expect("db");
	let Some(access) = store.access_control().ok().flatten() else {
		return (Vec::new(), Vec::new());
	};
	let mut enforcing = Vec::new();
	let mut trial = Vec::new();
	for group in &access.groups {
		match group.enforcement {
			magpie::rbac::GroupEnforcement::Enforce => enforcing.push(group.name.clone()),
			magpie::rbac::GroupEnforcement::Observe => trial.push(group.name.clone()),
			magpie::rbac::GroupEnforcement::Follow => {},
		}
	}
	(enforcing, trial)
}

fn presented_groups(headers: &HeaderMap) -> Vec<String> {
	headers
		.get_all("x-magpie-groups")
		.iter()
		.filter_map(|value| value.to_str().ok())
		.flat_map(|header| header.split(','))
		.map(str::trim)
		.filter(|value| !value.is_empty() && value.len() <= 100)
		.take(32)
		.map(str::to_string)
		.collect()
}

fn effective_guardrail_mode(
	state: &AppState,
	organisation: guardrail::Mode,
	actor: &str,
	presented: &[String],
) -> (guardrail::Mode, String) {
	let store = state.inner.store.lock().expect("db");
	let access = store.access_control().ok().flatten();
	let users = store.portal_users().unwrap_or_default();
	drop(store);
	let Some(access) = access else {
		return (organisation, "organisation".into());
	};
	let presented: Vec<&str> = presented.iter().map(String::as_str).collect();
	match access.effective_enforcement(&users, actor, &presented) {
		(magpie::rbac::EffectiveEnforcement::Organisation, _) => (organisation, "organisation".into()),
		(magpie::rbac::EffectiveEnforcement::Enforce, groups) => (
			guardrail::Mode::Enforce,
			format!("group:{}", groups.join(",")),
		),
		(magpie::rbac::EffectiveEnforcement::Observe, groups) => (
			guardrail::Mode::LogOnly,
			format!("group:{}", groups.join(",")),
		),
	}
}

fn load_rules(state: &AppState) -> Vec<DlpRule> {
	let docs = state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("dlp_rule")
		.unwrap_or_default();
	rules_from_documents(&docs)
}

fn rules_from_documents(docs: &[Document]) -> Vec<DlpRule> {
	let mut rules = dlp::default_rules();
	for doc in docs.iter().filter(|doc| doc.active) {
		if let Ok(rule) = serde_json::from_value::<DlpRule>(doc.body.clone())
			&& let Some(existing) = rules.iter_mut().find(|r| r.kind == rule.kind)
		{
			*existing = rule;
		}
	}
	rules
}

fn load_approvals(state: &AppState) -> Vec<Approval> {
	state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("approval")
		.unwrap_or_default()
		.iter()
		.filter(|doc| doc.active)
		.filter_map(|doc| serde_json::from_value(doc.body.clone()).ok())
		.collect()
}

fn load_argument_rules(state: &AppState) -> Vec<ArgumentRule> {
	state
		.inner
		.store
		.lock()
		.expect("db")
		.list_documents("argument_rule")
		.unwrap_or_default()
		.iter()
		.filter(|doc| doc.active)
		.filter_map(|doc| serde_json::from_value(doc.body.clone()).ok())
		.collect()
}

fn load_kill(state: &AppState) -> KillSwitch {
	state
		.inner
		.store
		.lock()
		.expect("db")
		.get_document("kill", "global")
		.ok()
		.flatten()
		.and_then(|doc| serde_json::from_value(doc.body).ok())
		.unwrap_or_default()
}

fn save_revision(
	state: &AppState,
	kind: &str,
	id: &str,
	actor: &str,
	after: Value,
	require_approval: bool,
) -> magpie::Result<magpie::change::RevisionStatus> {
	let store = state.inner.store.lock().expect("db");
	save_revision_in_store(&store, kind, id, actor, after, require_approval)
}

fn save_revision_in_store(
	store: &Store,
	kind: &str,
	id: &str,
	actor: &str,
	after: Value,
	require_approval: bool,
) -> magpie::Result<magpie::change::RevisionStatus> {
	let existing = store.get_document(kind, id)?;
	let before = existing
		.as_ref()
		.map(|doc| doc.body.clone())
		.unwrap_or(json!({}));
	let next_revision = existing.as_ref().map(|doc| doc.revision + 1).unwrap_or(1);
	let revision = magpie::change::propose(
		kind,
		id,
		actor,
		before,
		after.clone(),
		require_approval,
		Utc::now(),
	);
	let document = if revision.status == magpie::change::RevisionStatus::Active {
		Some(Document {
			kind: kind.into(),
			id: id.into(),
			body: after,
			revision: next_revision,
			updated_at: Utc::now().to_rfc3339(),
			updated_by: actor.into(),
			active: true,
		})
	} else {
		None
	};
	store.save_changes(&[(revision.clone(), document)])?;
	Ok(revision.status)
}

#[allow(clippy::too_many_arguments)]
fn record_audit(
	state: &AppState,
	kind: &str,
	actor: &str,
	agent: &str,
	tool: &str,
	model: &str,
	decision: &str,
	reason: &str,
) -> magpie::Result<()> {
	let event = AuditEvent::new(kind, actor, agent, tool, model, decision, reason, json!({}));
	state.inner.store.lock().expect("db").append_audit(&event)
}

fn record_approval_audit(
	state: &AppState,
	actor: &str,
	approval: &Approval,
	decision: &str,
	reason: &str,
) -> magpie::Result<()> {
	let (tool, model) = match approval.kind {
		ItemKind::Model => ("", approval.name.as_str()),
		ItemKind::Tool | ItemKind::McpServer => (approval.name.as_str(), ""),
	};
	let event = AuditEvent::new(
		"approval",
		actor,
		"",
		tool,
		model,
		decision,
		reason,
		json!({
			"id": approval.id,
			"kind": approval.kind,
			"expiresOn": approval.expires_on,
		}),
	);
	state.inner.store.lock().expect("db").append_audit(&event)
}

pub(crate) fn session_actor(session: &SessionRecord) -> &str {
	if session.email.trim().is_empty() {
		&session.subject
	} else {
		&session.email
	}
}

pub(crate) fn is_self_approval_item(
	doc_updated_by: &str,
	business_owner: &str,
	session: &SessionRecord,
) -> bool {
	let actor = session_actor(session).trim();
	let submitter = doc_updated_by.trim();
	let owner = business_owner.trim();
	let email = session.email.trim();
	let name = session.name.trim();
	let subject = session.subject.trim();
	submitter.eq_ignore_ascii_case(actor)
		|| (!subject.is_empty()
			&& (submitter.eq_ignore_ascii_case(subject) || owner.eq_ignore_ascii_case(subject)))
		|| (!email.is_empty()
			&& (submitter.eq_ignore_ascii_case(email) || owner.eq_ignore_ascii_case(email)))
		|| (!name.is_empty() && owner.eq_ignore_ascii_case(name))
}

pub fn validate_http_url(raw: &str) -> Result<reqwest::Url, &'static str> {
	let trimmed = raw.trim();
	let url = reqwest::Url::parse(trimmed).map_err(|_| "Enter a valid http:// or https:// URL.")?;
	if !matches!(url.scheme(), "http" | "https") {
		return Err("URL must use http:// or https://.");
	}
	if url.host_str().is_none() {
		return Err("URL must include a hostname.");
	}
	if !url.username().is_empty() || url.password().is_some() {
		return Err("URL must not embed a username or password.");
	}
	if url.fragment().is_some() {
		return Err("URL must not include a #fragment.");
	}
	Ok(url)
}

fn seed(store: &Store) -> magpie::Result<()> {
	let now = Utc::now().to_rfc3339();
	let put = |kind: &str, id: &str, body: Value| {
		store.put_document(&Document {
			kind: kind.into(),
			id: id.into(),
			body,
			revision: 1,
			updated_at: now.clone(),
			updated_by: "seed".into(),
			active: true,
		})
	};
	put(
		"settings",
		"global",
		json!({"sovereignMode": true, "telemetryEnabled": false, "presidioAnalyzerUrl": "", "capturePayloads": false, "retentionDays": 365, "requireApproval": true, "approvedProtected": ["example-au-model"]}),
	)?;
	put(
		"provider",
		"example-au-model",
		json!({"name": "example-au-model", "region": "ap-southeast-2", "kind": "model"}),
	)?;
	put(
		"provider",
		"example-offshore",
		json!({"name": "example-offshore", "region": "us-east-1", "kind": "model"}),
	)?;
	put(
		"agent",
		"example-briefing",
		json!({"name": "example-briefing-agent", "owner": "Alex Nguyen", "tools": ["example_search"], "models": ["example-au-model"]}),
	)?;
	put(
		"tool",
		"example_search",
		json!({"server": "example-notes", "name": "example_search", "status": "pending", "classification": "OFFICIAL"}),
	)?;
	let approval = Approval {
		id: "approval-example".into(),
		kind: ItemKind::Tool,
		name: "example_search".into(),
		business_owner: "Casey Morgan".into(),
		purpose: "Example only. Search approved briefing notes.".into(),
		classification: "OFFICIAL".into(),
		expires_on: "2027-06-01".into(),
		status: ApprovalStatus::Pending,
		use_case: UseCase::example(),
	};
	put(
		"approval",
		"approval-example",
		serde_json::to_value(&approval)?,
	)?;
	let model = Approval {
		id: "approval-model".into(),
		kind: ItemKind::Model,
		name: "example-au-model".into(),
		business_owner: "Casey Morgan".into(),
		purpose: "Example hosted model.".into(),
		classification: "OFFICIAL".into(),
		expires_on: "2027-06-01".into(),
		status: ApprovalStatus::Approved,
		use_case: UseCase::example(),
	};
	put("approval", "approval-model", serde_json::to_value(&model)?)?;
	put("kill", "global", json!({"global": false, "agents": []}))?;
	store.append_audit(&AuditEvent::new(
		"decision",
		"alex.nguyen@example.gov.au",
		"example-briefing-agent",
		"example_search",
		"example-au-model",
		"block",
		"Example only. Tool was not approved yet.",
		json!({"hits": []}),
	))?;
	Ok(())
}

/// Record the deployment's models once. Later portal edits are kept.
/// PROTECTED destinations are merged on every start, because a database
/// created before that list existed would otherwise keep blocking them.
fn bootstrap(
	store: &Store,
	models: &[(String, String)],
	owner: &str,
	protected: &[String],
) -> magpie::Result<()> {
	let now = Utc::now();
	let expires = (now + chrono::Duration::days(90))
		.format("%Y-%m-%d")
		.to_string();
	let owner = if owner.is_empty() {
		"Deployment owner"
	} else {
		owner
	};
	for (name, region) in models {
		let put = |kind: &str, id: &str, body: Value| -> magpie::Result<()> {
			if store.get_document(kind, id)?.is_some() {
				return Ok(());
			}
			store.put_document(&Document {
				kind: kind.into(),
				id: id.into(),
				body,
				revision: 1,
				updated_at: now.to_rfc3339(),
				updated_by: "deployment".into(),
				active: true,
			})
		};
		put(
			"provider",
			name,
			json!({"name": name, "region": region, "kind": "model"}),
		)?;
		let id = format!("approval-model-{name}");
		if store.get_document("approval", &id)?.is_some() {
			continue;
		}
		let approval = Approval {
			id: id.clone(),
			kind: ItemKind::Model,
			name: name.clone(),
			business_owner: owner.into(),
			purpose: "Approved in the deployment settings for the gateway rollout. Review before expiry."
				.into(),
			classification: "OFFICIAL".into(),
			expires_on: expires.clone(),
			status: ApprovalStatus::Approved,
			use_case: UseCase {
				name: "AI coding assistants through Magpie Gateway".into(),
				reference: "MAGPIE-UC-001".into(),
				description: "Developers use coding agents through the gateway.".into(),
				technology: "Generative AI".into(),
				lifecycle: "Pilot".into(),
				technical_standard: "partially applied".into(),
				domains: "Corporate and shared services".into(),
				usage_patterns: "Internal productivity".into(),
				owner_name: owner.into(),
				owner_email: if owner.contains('@') {
					owner.into()
				} else {
					"owner@invalid".into()
				},
				criteria: String::new(),
				inherent_risk: String::new(),
				residual_risk: String::new(),
				impact_assessment_date: String::new(),
				last_review: now.format("%Y-%m-%d").to_string(),
				next_review: expires.clone(),
			},
		};
		put("approval", &id, serde_json::to_value(&approval)?)?;
		store.append_audit(&AuditEvent::new(
			"approval",
			"deployment",
			"",
			"",
			name,
			"allow",
			&format!("Model approved from deployment settings until {expires}, region {region}."),
			json!({}),
		))?;
	}
	merge_protected(store, protected)?;
	Ok(())
}

fn merge_protected(store: &Store, protected: &[String]) -> magpie::Result<()> {
	if protected.is_empty() {
		return Ok(());
	}
	let existing = store.get_document("settings", "global")?;
	let mut body = existing
		.as_ref()
		.map(|doc| doc.body.clone())
		.unwrap_or_else(|| {
			json!({
				"sovereignMode": true,
				"telemetryEnabled": false,
				"presidioAnalyzerUrl": "",
				"capturePayloads": false,
				"retentionDays": 365,
				"requireApproval": true
			})
		});
	let mut list = body
		.get("approvedProtected")
		.and_then(|value| value.as_array())
		.cloned()
		.unwrap_or_default();
	let mut changed = existing.is_none() || body.get("approvedProtected").is_none();
	for name in protected {
		if name.is_empty() || list.iter().any(|item| item.as_str() == Some(name)) {
			continue;
		}
		list.push(json!(name));
		changed = true;
	}
	if !changed {
		return Ok(());
	}
	body["approvedProtected"] = json!(list);
	let revision = existing.as_ref().map(|doc| doc.revision + 1).unwrap_or(1);
	store.put_document(&Document {
		kind: "settings".into(),
		id: "global".into(),
		body,
		revision,
		updated_at: Utc::now().to_rfc3339(),
		updated_by: "deployment".into(),
		active: true,
	})
}

fn placeholder_approval(id: &str) -> Approval {
	Approval {
		id: id.into(),
		kind: ItemKind::Tool,
		name: id.into(),
		business_owner: String::new(),
		purpose: String::new(),
		classification: String::new(),
		expires_on: "2027-01-01".into(),
		status: ApprovalStatus::Pending,
		use_case: UseCase::example(),
	}
}

fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
	table_with_actions(headers, rows, &[])
}

fn table_with_actions(headers: &[&str], rows: &[Vec<String>], action_columns: &[usize]) -> String {
	let head = headers
		.iter()
		.map(|header| format!("<th scope=\"col\">{}</th>", ui::esc(header)))
		.collect::<String>();
	let body = rows
		.iter()
		.map(|row| {
			let cells = row
				.iter()
				.enumerate()
				.map(|(index, cell)| {
					if action_columns.contains(&index) && cell.starts_with("<form") {
						format!("<td>{cell}</td>")
					} else {
						format!("<td>{}</td>", ui::esc(cell))
					}
				})
				.collect::<String>();
			format!("<tr>{cells}</tr>")
		})
		.collect::<String>();
	format!(
		"<div class=\"table-scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Data table\"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"
	)
}

fn rows_audit(events: &[AuditEvent]) -> Vec<Vec<String>> {
	events
		.iter()
		.map(|event| {
			vec![
				event.at.to_rfc3339(),
				event.actor.clone(),
				event.agent_id.clone(),
				event.model.clone(),
				event.tool.clone(),
				event.decision.clone(),
				event.reason.clone(),
			]
		})
		.collect()
}

fn rows_audit_full(events: &[AuditEvent]) -> Vec<Vec<String>> {
	events
		.iter()
		.map(|event| {
			vec![
				event.at.to_rfc3339(),
				event.kind.clone(),
				event.actor.clone(),
				event.agent_id.clone(),
				event.model.clone(),
				event.tool.clone(),
				event.decision.clone(),
				event.reason.clone(),
				tuning_links(event),
			]
		})
		.collect()
}

fn tuning_links(event: &AuditEvent) -> String {
	let kinds = serde_json::from_value::<Vec<dlp::PublicHit>>(event.detail["hits"].clone())
		.unwrap_or_default()
		.iter()
		.map(|hit| {
			serde_json::to_value(hit.kind)
				.unwrap()
				.as_str()
				.unwrap()
				.to_string()
		})
		.collect::<std::collections::BTreeSet<_>>();
	kinds.into_iter().map(|kind|format!(r#"<form method="get" action="/ui/dlp-tuning"><input type="hidden" name="detector" value="{}"><button type="submit">Tune {}</button></form>"#,ui::esc(&kind),ui::esc(&kind))).collect()
}

fn selected(on: bool) -> &'static str {
	if on { "selected" } else { "" }
}

fn blank_to_none(value: &str) -> Option<String> {
	let trimmed = value.trim();
	if trimmed.is_empty() {
		None
	} else {
		Some(trimmed.to_string())
	}
}

fn second_person(state: &AppState) -> bool {
	load_settings(state).require_approval
}

fn tally_table(events: &[AuditEvent], field: impl Fn(&AuditEvent) -> &str, label: &str) -> String {
	let mut counts: Vec<(String, usize)> = Vec::new();
	for event in events {
		let name = field(event);
		if name.is_empty() {
			continue;
		}
		if let Some(found) = counts.iter_mut().find(|(existing, _)| existing == name) {
			found.1 += 1;
		} else {
			counts.push((name.to_string(), 1));
		}
	}
	counts.sort_by_key(|item| std::cmp::Reverse(item.1));
	counts.truncate(5);
	let rows = counts
		.iter()
		.map(|(name, count)| vec![name.clone(), count.to_string()])
		.collect::<Vec<_>>();
	table(&[label, "Events"], &rows)
}

fn pending_html(state: &AppState) -> String {
	let revisions = state
		.inner
		.store
		.lock()
		.expect("db")
		.list_pending_revisions()
		.unwrap_or_default();
	if revisions.is_empty() {
		return "<h2>Pending changes</h2><p>No change is waiting for a second person.</p>".into();
	}
	let rows = revisions
		.iter()
		.map(|revision| {
			let diff = magpie::change::summarise_diff(&revision.before, &revision.after).join("; ");
			vec![
				revision.kind.clone(),
				revision.doc_id.clone(),
				revision.actor.clone(),
				diff,
				format!(
					"<form method=\"post\" action=\"/revisions/{}/approve\"><button type=\"submit\">Approve</button></form>",
					ui::esc(&revision.id)
				),
			]
		})
		.collect::<Vec<_>>();
	format!(
		"<h2>Pending changes</h2><p>The person who wrote a change cannot approve it.</p>{}",
		table_with_actions(
			&["Kind", "Document", "Author", "Diff", "Action"],
			&rows,
			&[4]
		)
	)
}

fn mock_claims(who: &str, nonce: &str, audience: &str) -> Option<IdClaims> {
	let (sub, email, name, groups) = match who {
		"alex" => (
			"example-user",
			"alex.nguyen@example.gov.au",
			"Alex Nguyen",
			vec![
				"magpie-approvers".into(),
				"magpie-policy-editors".into(),
				"magpie-auditors".into(),
			],
		),
		"sam" => (
			"example-admin",
			"sam.patel@example.gov.au",
			"Sam Patel",
			vec!["magpie-admins".into()],
		),
		_ => return None,
	};
	Some(IdClaims {
		sub: sub.into(),
		email: Some(email.into()),
		name: Some(name.into()),
		preferred_username: None,
		groups,
		roles: vec![],
		nonce: Some(nonce.into()),
		iss: "mock".into(),
		aud: json!(audience),
		exp: (Utc::now() + chrono::Duration::minutes(5)).timestamp() as usize,
		events: json!({}),
	})
}

pub(crate) fn sanitised_host(headers: &HeaderMap) -> Option<&str> {
	let raw = headers
		.get(header::HOST)
		.and_then(|value| value.to_str().ok())?
		.trim();
	if raw.is_empty()
		|| raw.len() > 255
		|| raw
			.chars()
			.any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#'))
	{
		return None;
	}
	Some(raw)
}

fn public_base(headers: &HeaderMap) -> String {
	let host = sanitised_host(headers).unwrap_or("127.0.0.1");
	let scheme = headers
		.get("x-forwarded-proto")
		.and_then(|value| value.to_str().ok())
		.and_then(|value| value.split(',').next())
		.map(str::trim)
		.filter(|value| value.eq_ignore_ascii_case("https"))
		.map(|_| "https")
		.unwrap_or("http");
	format!("{scheme}://{host}")
}

fn session_cookie(value: &str, secure: bool, max_age: Duration) -> String {
	let secure = if secure { "; Secure" } else { "" };
	format!(
		"magpie_session={value}; HttpOnly; SameSite=Lax; Path=/{secure}; Max-Age={}",
		max_age.as_secs()
	)
}

pub(crate) fn clear_session_cookie(secure: bool) -> String {
	let secure = if secure { "; Secure" } else { "" };
	format!("magpie_session=; HttpOnly; SameSite=Lax; Path=/{secure}; Max-Age=0")
}

fn clear_login_cookie(secure: bool) -> String {
	let secure = if secure { "; Secure" } else { "" };
	format!("magpie_login=; HttpOnly; SameSite=Lax; Path=/{secure}; Max-Age=0")
}

fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
	for value in headers.get_all(header::COOKIE) {
		let Ok(raw) = value.to_str() else {
			continue;
		};
		for part in raw.split(';') {
			let mut pair = part.trim().splitn(2, '=');
			if pair.next() == Some(name) {
				return pair.next().map(|value| value.to_string());
			}
		}
	}
	None
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
	headers.get(name).and_then(|value| value.to_str().ok())
}

/// Session headers agents send, after any `x-<agent>-session-id` such as Claude Code's.
const CONVERSATION_HEADERS: &[&str] = &[
	"session-id",
	"session_id",
	"thread-id",
	"conversation_id",
	"x-session-id",
];

fn conversation_header(headers: &HeaderMap) -> Option<(header::HeaderName, &str)> {
	let vendor = headers
		.keys()
		.find(|name| {
			let name = name.as_str();
			name.starts_with("x-") && name.ends_with("-session-id") && name != "x-session-id"
		})
		.cloned();
	vendor
		.into_iter()
		.chain(
			CONVERSATION_HEADERS
				.iter()
				.map(|name| header::HeaderName::from_static(name)),
		)
		.find_map(|name| {
			let value = header_str(headers, name.as_str())?.trim();
			(!value.is_empty() && value.len() <= 256).then_some((name, value))
		})
}

/// W3C `traceparent` trace and parent span IDs, when well formed.
fn trace_context(headers: &HeaderMap) -> Option<(String, String)> {
	let mut parts = header_str(headers, "traceparent")?.trim().split('-');
	let (version, trace, span, flags) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
	if version == "00" && parts.next().is_some() {
		return None;
	}
	let hex = |value: &str, len: usize| {
		value.len() == len
			&& value
				.bytes()
				.all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
	};
	// All-zero trace and span IDs are invalid.
	let id = |value: &str, len: usize| hex(value, len) && value.bytes().any(|b| b != b'0');
	(hex(version, 2) && version != "ff" && id(trace, 32) && id(span, 16) && hex(flags, 2))
		.then(|| (trace.into(), span.into()))
}

/// Carry the client's correlation headers into governance headers. They link
/// records to traces and never decide identity or policy.
pub(crate) fn copy_correlation(from: &HeaderMap, to: &mut HeaderMap) {
	if let Some(value) = from.get("traceparent") {
		to.insert("traceparent", value.clone());
	}
	if let Some((name, value)) = conversation_header(from)
		&& let Ok(value) = value.parse()
	{
		to.insert(name, value);
	}
}

pub(crate) fn telemetry_from(headers: &HeaderMap) -> magpie::audit::Telemetry {
	let (trace_id, span_id) = trace_context(headers).unwrap_or_default();
	magpie::audit::Telemetry {
		operation: if header_str(headers, "x-magpie-tool").is_some() {
			"execute_tool"
		} else {
			"chat"
		}
		.into(),
		provider: match header_str(headers, "x-magpie-destination") {
			Some("claude" | "anthropic") => "anthropic",
			Some("codex" | "openai") => "openai",
			_ => "",
		}
		.into(),
		conversation_id: conversation_header(headers)
			.map(|(_, value)| value.into())
			.unwrap_or_default(),
		trace_id,
		span_id,
		..Default::default()
	}
}

fn join_header_values(headers: &HeaderMap, name: &str) -> Option<String> {
	let values: Vec<&str> = headers
		.get_all(name)
		.iter()
		.filter_map(|value| value.to_str().ok())
		.filter(|value| !value.trim().is_empty())
		.collect();
	if values.is_empty() {
		None
	} else {
		Some(values.join("\n"))
	}
}

fn metadata_from(headers: &HeaderMap) -> std::collections::BTreeMap<String, String> {
	let mut map = std::collections::BTreeMap::new();
	if let Some(value) = join_header_values(headers, "x-magpie-marking") {
		map.insert("classification".into(), value);
	}
	if let Some(value) = join_header_values(headers, "x-magpie-caveat") {
		map.insert("caveat".into(), value);
	}
	map
}

#[derive(Deserialize)]
struct CallbackQuery {
	code: Option<String>,
	state: Option<String>,
	error: Option<String>,
	error_description: Option<String>,
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn table_only_renders_forms_in_explicit_action_columns() {
		let untrusted = "<form><img src=x onerror=alert(1)></form>";
		let trusted = "<form method=post><button>Approve</button></form>";
		let html = table_with_actions(
			&["Name", "Action"],
			&[vec![untrusted.into(), trusted.into()]],
			&[1],
		);
		assert!(!html.contains(untrusted));
		assert!(html.contains("&lt;form&gt;"));
		assert!(html.contains(trusted));
		assert!(!table(&["Name"], &[vec![untrusted.into()]]).contains(untrusted));
	}

	#[test]
	fn bootstrap_allows_deployment_models_for_protected_traffic() {
		let store = Store::open_memory().unwrap();
		let destination = "bedrock:au.anthropic.claude-opus-4-6-v1";
		bootstrap(
			&store,
			&[("claude-opus-4-6".into(), "ap-southeast-2".into())],
			"owner@example.com",
			&[destination.into()],
		)
		.unwrap();
		let doc = store.get_document("settings", "global").unwrap().unwrap();
		let list = doc.body["approvedProtected"].as_array().unwrap();
		assert_eq!(list.len(), 1);
		assert_eq!(list[0], destination);
		assert!(
			store
				.get_document("approval", "approval-model-claude-opus-4-6")
				.unwrap()
				.is_some()
		);

		bootstrap(
			&store,
			&[("claude-opus-4-6".into(), "ap-southeast-2".into())],
			"owner@example.com",
			&[
				destination.into(),
				"bedrock:au.anthropic.claude-sonnet-4-6".into(),
			],
		)
		.unwrap();
		let doc = store.get_document("settings", "global").unwrap().unwrap();
		let list = doc.body["approvedProtected"].as_array().unwrap();
		assert_eq!(list.len(), 2);
		assert_eq!(doc.revision, 2);
	}

	#[test]
	fn ui_esc_escapes_single_quotes_and_clear_cookie_respects_secure() {
		let escaped = ui::esc("a' onclick='alert(1)\"&<>");
		assert!(!escaped.contains('\''));
		assert!(escaped.contains("&#x27;"));
		assert!(clear_session_cookie(true).contains("; Secure"));
		assert!(!clear_session_cookie(false).contains("; Secure"));
	}

	#[test]
	fn validate_http_url_rejects_credentials_fragments_and_non_http_schemes() {
		assert!(validate_http_url("https://presidio.internal:5002/analyze").is_ok());
		assert!(validate_http_url("http://127.0.0.1:8080/ingest").is_ok());
		assert!(validate_http_url("ftp://example.com/file").is_err());
		assert!(validate_http_url("javascript:alert(1)").is_err());
		assert!(validate_http_url("https://user:pass@example.com/hook").is_err());
		assert!(validate_http_url("https://example.com/hook#frag").is_err());
		assert!(validate_http_url("not a url").is_err());
	}

	#[test]
	fn public_base_session_cookie_and_trace_context_are_strict() {
		let mut headers = HeaderMap::new();
		headers.insert(header::HOST, "portal.example.gov.au:8443".parse().unwrap());
		headers.insert("x-forwarded-proto", "HTTPS, http".parse().unwrap());
		assert_eq!(public_base(&headers), "https://portal.example.gov.au:8443");

		let mut bad_host = HeaderMap::new();
		bad_host.insert(header::HOST, "evil.example/path@victim".parse().unwrap());
		assert_eq!(public_base(&bad_host), "http://127.0.0.1");

		assert!(
			session_cookie("tok", true, Duration::from_secs(3600)).contains("; Secure; Max-Age=3600")
		);
		assert!(clear_login_cookie(true).contains("magpie_login=;"));
		assert!(clear_login_cookie(true).contains("; Max-Age=0"));

		let mut good_trace = HeaderMap::new();
		good_trace.insert(
			"traceparent",
			"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
				.parse()
				.unwrap(),
		);
		assert_eq!(
			trace_context(&good_trace),
			Some((
				"4bf92f3577b34da6a3ce929d0e0e4736".into(),
				"00f067aa0ba902b7".into()
			))
		);
		for bad in [
			"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
			"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-ZZ",
			"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
		] {
			let mut h = HeaderMap::new();
			h.insert("traceparent", bad.parse().unwrap());
			assert!(trace_context(&h).is_none(), "expected rejection for {bad}");
		}

		let mut marked = HeaderMap::new();
		marked.insert("x-magpie-marking", "PROTECTED".parse().unwrap());
		marked.insert("x-magpie-caveat", "CABINET".parse().unwrap());
		let meta = metadata_from(&marked);
		assert_eq!(
			meta.get("classification").map(String::as_str),
			Some("PROTECTED")
		);
		assert_eq!(meta.get("caveat").map(String::as_str), Some("CABINET"));

		// Multiple marking, caveat, and group headers must all be honoured so a
		// lower-classification or trial header cannot shadow a stricter header.
		let mut multi_marked = HeaderMap::new();
		multi_marked.append("x-magpie-marking", "OFFICIAL".parse().unwrap());
		multi_marked.append("x-magpie-marking", "PROTECTED".parse().unwrap());
		multi_marked.append("x-magpie-caveat", "NONE".parse().unwrap());
		multi_marked.append("x-magpie-caveat", "CABINET".parse().unwrap());
		multi_marked.append("x-magpie-groups", "trial-team".parse().unwrap());
		multi_marked.append("x-magpie-groups", "enforced-team, ops".parse().unwrap());
		let multi_meta = metadata_from(&multi_marked);
		let scanned = magpie::pspf::scan_metadata(&multi_meta);
		assert_eq!(scanned.highest(), Some(magpie::pspf::Marking::Protected));
		assert!(scanned.caveats.contains(&magpie::pspf::Caveat::Cabinet));
		assert_eq!(
			presented_groups(&multi_marked),
			vec!["trial-team", "enforced-team", "ops"]
		);

		// HTTP/2 (RFC 9113) may split cookies across multiple Cookie header fields.
		let mut multi_cookie = HeaderMap::new();
		multi_cookie.append(header::COOKIE, "other=1".parse().unwrap());
		multi_cookie.append(
			header::COOKIE,
			"magpie_session=second-header-token; theme=light"
				.parse()
				.unwrap(),
		);
		assert_eq!(
			read_cookie(&multi_cookie, "magpie_session").as_deref(),
			Some("second-header-token")
		);
		assert_eq!(read_cookie(&multi_cookie, "other").as_deref(), Some("1"));
		assert_eq!(read_cookie(&multi_cookie, "missing"), None);
	}
}
