//! Authenticated bridge for the upstream Agentgateway UI and management API.
//! Only explicit management routes are forwarded; admin/debug endpoints stay private.
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use magpie::audit::AuditEvent;
use magpie::identity::Permission;
use serde_json::{Value, json};

use crate::{AppState, access, load_settings, session_cookie, session_from};

pub fn routes() -> Router<AppState> {
	Router::new()
		.route("/ui", get(proxy))
		.route("/ui/", get(proxy))
		.route("/ui/{*path}", get(proxy))
		.route("/api/runtime", get(proxy))
		.route("/api/config", any(proxy))
		.route("/api/config/effective", get(proxy))
		.route("/api/config/resources", any(proxy))
		.route("/api/config/resources/{*path}", any(proxy))
		.route("/api/cel", any(proxy))
		.route("/api/logs/{*path}", any(proxy))
		.route("/api/costs/{*path}", any(proxy))
		.route("/api/budgets/status", get(proxy))
		.route("/config_dump", get(proxy))
		.route("/api/magpie/session", get(session))
		.route("/assets/magpie/{*path}", get(asset))
}

pub(super) fn redirect_signed_in(state: &AppState, headers: &HeaderMap) -> Option<Response> {
	let (session, cookie) = session_from(state, headers).ok()?;
	let native = !state.inner.config.gateway_admin_url.is_empty()
		&& access::allows(state, &session, Permission::ReadGatewayConfig);
	let mut response = Redirect::to(if native {
		"/ui/"
	} else if !state.inner.config.gateway_ui_dir.is_empty() {
		"/ui/account"
	} else {
		"/dashboard"
	})
	.into_response();
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
	response.headers_mut().insert(
		header::SET_COOKIE,
		session_cookie(
			&cookie,
			state.inner.config.cookie_secure,
			state.inner.config.absolute,
		)
		.parse()
		.unwrap(),
	);
	Some(response)
}

pub async fn home(State(state): State<AppState>, headers: HeaderMap) -> Response {
	redirect_signed_in(&state, &headers).unwrap_or_else(|| {
		Redirect::to(if !state.inner.config.gateway_ui_dir.is_empty() {
			"/ui/account"
		} else {
			"/dashboard"
		})
		.into_response()
	})
}

async fn asset(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
	let (kind, bytes): (&str, &[u8]) = match path.as_str() {
		"brand.css" => ("text/css", include_bytes!("../assets/brand.css")),
		"brand.js" => ("text/javascript", include_bytes!("../assets/brand.js")),
		"mark.svg" => ("image/svg+xml", include_bytes!("../assets/mark.svg")),
		"magpie-emblem-v1.webp" => (
			"image/webp",
			include_bytes!("../assets/magpie-emblem-v1.webp"),
		),
		"magpie-banner-v1.webp" => (
			"image/webp",
			include_bytes!("../assets/magpie-banner-v1.webp"),
		),
		"magpie-portrait-v1.webp" => (
			"image/webp",
			include_bytes!("../assets/magpie-portrait-v1.webp"),
		),
		_ => return StatusCode::NOT_FOUND.into_response(),
	};
	(
		[
			(header::CONTENT_TYPE, kind),
			(header::CACHE_CONTROL, "public, max-age=300"),
		],
		bytes,
	)
		.into_response()
}

async fn session(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let (session, cookie) = match session_from(&state, &headers) {
		Ok(s) => s,
		Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
	};
	let links: Vec<_> = crate::ui::NAV
		.iter()
		.filter(|n| access::allows(&state, &session, access::page_permission(n.path)))
		.map(|n| json!({"href": n.path, "label": n.label}))
		.collect();
	let (enforcing, trial) = super::cohort_names(&state);
	let settings = load_settings(&state);
	let kill = crate::control_centre::active_kill_switch(&state);
	let can_view_control_centre = crate::control_centre::can_view_control_centre(&state, &session);
	let can_view_approvals = crate::control_centre::can_view_approvals(&state, &session);
	let can_view_identity = crate::enterprise::can_view_identity(&state, &session);
	let can_view_evidence = crate::enterprise::can_view_evidence(&state, &session);
	let can_view_sinks = access::allows(&state, &session, Permission::ReadSettings);
	let pending_count = if can_view_approvals {
		let (revs, items) = crate::control_centre::pending_counts(&state);
		revs + items
	} else {
		0
	};
	let mut response = Json(json!({
			"name": session.name,
			"subject": session.subject,
			"email": session.email,
			"canLogout": true,
			"canReadGateway": access::allows(&state, &session, Permission::ReadGatewayConfig),
			"canManagePeople": access::allows(&state, &session, Permission::ManageAccess),
			"canUseSubscriptionPools": crate::pools::can_use(&state, &session),
			"canViewControlCentre": can_view_control_centre,
			"canViewApprovals": can_view_approvals,
			"canViewIdentity": can_view_identity,
			"canViewEvidence": can_view_evidence,
			"canViewSinks": can_view_sinks,
			"roles": access::role_names(&state, &session),
			"mode": settings.guardrail_mode.as_str(),
			"sovereignMode": settings.sovereign_mode,
			"killGlobal": kill.global,
			"killAgents": kill.agents,
			"pendingCount": pending_count,
			"enforcingGroups": enforcing,
			"trialGroups": trial,
			"canChangeEnforcement": access::allows(&state, &session, Permission::ChangeEnforcement),
			"links": links,
	}))
	.into_response();
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
	response.headers_mut().insert(
		header::SET_COOKIE,
		session_cookie(
			&cookie,
			state.inner.config.cookie_secure,
			state.inner.config.absolute,
		)
		.parse()
		.unwrap(),
	);
	response
}

fn is_safe_proxy_path(path: &str) -> bool {
	if !path.starts_with('/') || path.contains('\\') || path.contains("//") {
		return false;
	}
	let lower = path.to_ascii_lowercase();
	if lower.contains("%2e")
		|| lower.contains("%2f")
		|| lower.contains("%5c")
		|| lower.contains("%00")
	{
		return false;
	}
	!path
		.split('/')
		.any(|segment| segment == "." || segment == "..")
}

/// Exact allowlist, including read-only POST APIs used by logs and CEL.
fn action(method: &Method, path: &str) -> Option<Permission> {
	use Permission::*;
	if !is_safe_proxy_path(path) {
		return None;
	}
	if method == Method::GET
		&& (path == "/ui"
			|| path.starts_with("/ui/")
			|| matches!(
				path,
				"/api/runtime"
					| "/api/config"
					| "/api/config/effective"
					| "/api/config/resources"
					| "/config_dump"
					| "/api/costs/models"
					| "/api/budgets/status"
			))
	{
		return Some(ReadGatewayConfig);
	}
	if method == Method::POST {
		return match path {
			"/api/config" => Some(ReadGatewayConfig), // Each changed field is authorised below.
			"/api/cel" => Some(RunGatewayCel),
			"/api/logs/search" | "/api/logs/get" | "/api/logs/tail" | "/api/logs/analytics/summary" => {
				Some(ReadGatewayLogs)
			},
			"/api/costs/refresh-base" => Some(EditGatewaySettings),
			_ => None,
		};
	}
	if let Some(resource) = path.strip_prefix("/api/config/resources/") {
		let kind = resource.split('/').next()?;
		let permission = match kind {
			"llm.provider" => EditGatewayProviders,
			"llm.model" | "llm.virtualModel" => EditGatewayModels,
			"llm.apiKey" => EditGatewayKeys,
			"llm.policy" => EditGatewayPolicies,
			"mcp.target" | "mcp.policy" | "mcp.settings" => EditGatewayMcp,
			"traffic.gateway" | "traffic.route" | "traffic.tcpRoute" | "frontend.policy" => {
				EditGatewayTraffic
			},
			"modelCatalog" | "llm.settings" | "ui.policy" => EditGatewaySettings,
			_ => return None,
		};
		return if method == Method::GET {
			Some(ReadGatewayConfig)
		} else if method == Method::PUT || method == Method::DELETE {
			Some(permission)
		} else {
			None
		};
	}
	None
}

fn matches_prefix(path: &str, prefix: &str) -> bool {
	path
		.strip_prefix(prefix)
		.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn changed_actions(before: &Value, after: &Value) -> Vec<Permission> {
	use Permission::*;
	fn walk(before: &Value, after: &Value, path: &str, out: &mut Vec<Permission>) {
		if before == after {
			return;
		}
		// Objects can be added/removed as a whole. Walk non-empty key sets so a
		// new key cannot bypass a more specific permission by replacing its parent;
		// if an empty object replaces (or is replaced by) a non-object, fall through
		// so the path itself still requires its edit permission.
		if before.is_object() || after.is_object() {
			let keys: std::collections::BTreeSet<_> = before
				.as_object()
				.into_iter()
				.flat_map(|v| v.keys())
				.chain(after.as_object().into_iter().flat_map(|v| v.keys()))
				.collect();
			if !keys.is_empty() {
				for key in keys {
					walk(&before[key], &after[key], &format!("{path}/{key}"), out);
				}
				return;
			}
		}
		let permission = if matches_prefix(path, "/llm/policies/apiKey") {
			EditGatewayKeys
		} else if matches_prefix(path, "/llm/models") || matches_prefix(path, "/llm/virtualModels") {
			EditGatewayModels
		} else if matches_prefix(path, "/llm/providers") {
			EditGatewayProviders
		} else if matches_prefix(path, "/llm/policies") {
			EditGatewayPolicies
		} else if matches_prefix(path, "/mcp") {
			EditGatewayMcp
		} else if ["/binds", "/gateways", "/routes", "/tcpRoutes", "/policies"]
			.iter()
			.any(|p| matches_prefix(path, p))
		{
			EditGatewayTraffic
		} else {
			EditGatewaySettings
		};
		if !out.contains(&permission) {
			out.push(permission);
		}
	}
	let mut out = vec![];
	walk(before, after, "", &mut out);
	out
}

fn audit_gateway_action(
	state: &AppState,
	session: &magpie::identity::SessionRecord,
	decision: &str,
	reason: &str,
	method: &Method,
	path: &str,
	status: StatusCode,
) {
	let _ = state
		.inner
		.store
		.lock()
		.expect("db")
		.append_audit(&AuditEvent::new(
			"gateway-config",
			crate::session_actor(session),
			"",
			"",
			"",
			decision,
			reason,
			json!({"method": method.as_str(), "path": path, "status": status.as_u16()}),
		));
}

async fn proxy(State(state): State<AppState>, request: Request) -> Response {
	let path = request.uri().path();
	if request.method() == Method::GET && !state.inner.config.gateway_ui_dir.is_empty() {
		if path.trim_end_matches('/') == "/ui/login"
			&& let Some(response) = redirect_signed_in(&state, request.headers())
		{
			return response;
		}
		let public = matches!(
			path,
			"/ui/login" | "/ui/accept-invitation" | "/ui/reset-password"
		) || path.starts_with("/ui/assets/")
			|| path == "/ui/favicon.svg";
		if public {
			return serve_frontend(&state, path, "");
		}
		if path == "/ui" || path.starts_with("/ui/") {
			return match session_from(&state, request.headers()) {
				Ok((_, cookie)) => serve_frontend(&state, path, &cookie),
				Err(r) => r,
			};
		}
	}

	let base = state.inner.config.gateway_admin_url.trim_end_matches('/');
	if base.is_empty() {
		return StatusCode::NOT_FOUND.into_response();
	}
	let path = request.uri().path().to_owned();
	let method = request.method().clone();
	let Some(permission) = action(&method, &path) else {
		return StatusCode::NOT_FOUND.into_response();
	};
	let (session, cookie) = match session_from(&state, request.headers()) {
		Ok(s) => s,
		Err(response) => {
			if path.starts_with("/ui") {
				return response;
			}
			return (
				StatusCode::UNAUTHORIZED,
				[(header::LOCATION, "/login")],
				"Sign in to Magpie.",
			)
				.into_response();
		},
	};
	if !access::allows(&state, &session, permission) {
		return (
			StatusCode::FORBIDDEN,
			"Your role cannot perform this gateway action.",
		)
			.into_response();
	}
	if path.starts_with("/ui") && !state.inner.config.gateway_ui_dir.is_empty() {
		return serve_frontend(&state, &path, &cookie);
	}
	if method != Method::GET {
		if !crate::accounts::same_origin(&state, request.headers()) {
			return (
				StatusCode::FORBIDDEN,
				"Cross-origin management requests are not allowed.",
			)
				.into_response();
		}
		if !request
			.headers()
			.get(header::CONTENT_TYPE)
			.and_then(|h| h.to_str().ok())
			.and_then(|s| s.split(';').next())
			.is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
			&& method != Method::DELETE
		{
			return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "Use application/json.").into_response();
		}
	}
	let uri = request
		.uri()
		.path_and_query()
		.map(|v| v.as_str())
		.unwrap_or(&path)
		.to_owned();
	let body = match to_bytes(request.into_body(), 4 * 1024 * 1024).await {
		Ok(b) => b,
		Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
	};
	// Serialise the read/check/write sequence to prevent stale privilege checks.
	let _write = if method != Method::GET {
		Some(state.inner.gateway_write.lock().await)
	} else {
		None
	};
	if method == Method::POST && path == "/api/config" {
		let after: Value = match serde_json::from_slice::<Value>(&body) {
			Ok(v) if v.is_object() => v,
			_ => return (StatusCode::BAD_REQUEST, "Expected a configuration object.").into_response(),
		};
		let before = match state
			.inner
			.gateway_client
			.get(format!("{base}/api/config"))
			.timeout(Duration::from_secs(30))
			.send()
			.await
		{
			Ok(r) if r.status().is_success() => crate::read_body_limited(r, 16 * 1024 * 1024)
				.await
				.ok()
				.and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()),
			_ => None,
		};
		let Some(before) = before else {
			return StatusCode::BAD_GATEWAY.into_response();
		};
		// The admin socket must remain private behind this authenticated bridge.
		for pointer in [
			"/config/adminAddr",
			"/config/readinessAddr",
			"/config/statsAddr",
		] {
			if before.pointer(pointer) != after.pointer(pointer) {
				audit_gateway_action(
					&state,
					&session,
					"deny",
					"Blocked attempt to change managed gateway listener address.",
					&method,
					&path,
					StatusCode::BAD_REQUEST,
				);
				return (
					StatusCode::BAD_REQUEST,
					"Management and health listener addresses are managed by the deployment.",
				)
					.into_response();
			}
		}
		let changes = changed_actions(&before, &after);
		if changes.is_empty() {
			let can_edit = magpie::rbac::ACTIONS.iter().any(|(p, name, _)| {
				name.starts_with("editGateway") && access::allows(&state, &session, *p)
			});
			if !can_edit {
				audit_gateway_action(
					&state,
					&session,
					"deny",
					"Role lacks permission to modify gateway configuration.",
					&method,
					&path,
					StatusCode::FORBIDDEN,
				);
				return (
					StatusCode::FORBIDDEN,
					"Your role cannot modify gateway configuration.",
				)
					.into_response();
			}
		}
		for p in changes {
			if !access::allows(&state, &session, p) {
				audit_gateway_action(
					&state,
					&session,
					"deny",
					"Role lacks permission for requested gateway configuration change.",
					&method,
					&path,
					StatusCode::FORBIDDEN,
				);
				return (
					StatusCode::FORBIDDEN,
					format!("Your role lacks {p:?} for this configuration change."),
				)
					.into_response();
			}
		}
	}
	let mut upstream_req = state
		.inner
		.gateway_client
		.request(method.clone(), format!("{base}{uri}"));
	if path != "/api/logs/tail" {
		let timeout_secs = if path == "/api/costs/refresh-base" {
			60
		} else {
			30
		};
		upstream_req = upstream_req.timeout(Duration::from_secs(timeout_secs));
	}
	if method != Method::GET {
		upstream_req = upstream_req.header(header::CONTENT_TYPE, "application/json");
	}
	let upstream = match upstream_req.body(body).send().await {
		Ok(r) => r,
		Err(_) => {
			return (
				StatusCode::BAD_GATEWAY,
				"The gateway console is temporarily unavailable.",
			)
				.into_response();
		},
	};
	let status = upstream.status();
	let content_type = upstream.headers().get(header::CONTENT_TYPE).cloned();
	let is_html = content_type
		.as_ref()
		.and_then(|v| v.to_str().ok())
		.is_some_and(|v| v.starts_with("text/html"));
	if method != Method::GET
		&& (path == "/api/config"
			|| path.starts_with("/api/config/resources/")
			|| path == "/api/costs/refresh-base")
	{
		audit_gateway_action(
			&state,
			&session,
			if status.is_success() { "allow" } else { "deny" },
			"Native gateway management action.",
			&method,
			&path,
			status,
		);
	}
	let response_body = if path.starts_with("/ui") && is_html && status.is_success() {
		let bytes = match crate::read_body_limited(upstream, 16 * 1024 * 1024).await {
			Ok(b) => b,
			Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
		};
		let html = String::from_utf8_lossy(&bytes);
		Body::from(brand_html(&html))
	} else if path == "/api/runtime" && status.is_success() {
		let bytes = match crate::read_body_limited(upstream, 4 * 1024 * 1024).await {
			Ok(b) => b,
			Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
		};
		let mut runtime = match serde_json::from_slice::<Value>(&bytes) {
			Ok(v) if v.is_object() => v,
			_ => return StatusCode::BAD_GATEWAY.into_response(),
		};
		runtime["user"] = json!({"subject": session.subject, "name": session.name, "email": session.email, "canLogout": true});
		let can_edit = magpie::rbac::ACTIONS
			.iter()
			.any(|(p, name, _)| name.starts_with("editGateway") && access::allows(&state, &session, *p));
		if !can_edit {
			let ui = runtime
				.as_object_mut()
				.expect("runtime checked as object")
				.entry("ui")
				.or_insert_with(|| json!({}));
			if !ui.is_object() {
				*ui = json!({});
			}
			ui["configStoreMode"] = "readOnly".into();
		}
		match serde_json::to_vec(&runtime) {
			Ok(encoded) => Body::from(encoded),
			Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
		}
	} else {
		Body::from_stream(upstream.bytes_stream())
	};
	let mut response = Response::new(response_body);
	*response.status_mut() = status;
	if let Some(ct) = content_type {
		response.headers_mut().insert(header::CONTENT_TYPE, ct);
	}
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
	response.headers_mut().insert(
		header::SET_COOKIE,
		session_cookie(
			&cookie,
			state.inner.config.cookie_secure,
			state.inner.config.absolute,
		)
		.parse()
		.unwrap(),
	);
	response
}

fn brand_html(html: &str) -> String {
	html.replace("<title>agentgateway</title>", "<title>Magpie Gateway</title>")
        .replace("href=\"/ui/favicon.svg\"", "href=\"/assets/magpie/magpie-emblem-v1.webp\"")
        .replace("</head>", "<link rel=\"stylesheet\" href=\"/assets/magpie/brand.css\"><script src=\"/assets/magpie/brand.js\" defer></script></head>")
}

fn serve_frontend(state: &AppState, path: &str, cookie: &str) -> Response {
	let relative = path
		.strip_prefix("/ui")
		.unwrap_or("")
		.trim_start_matches('/');
	let relative = if relative.is_empty() || !relative.rsplit('/').next().unwrap_or("").contains('.')
	{
		"index.html"
	} else {
		relative
	};
	if !std::path::Path::new(relative)
		.components()
		.all(|p| matches!(p, std::path::Component::Normal(_)))
		|| relative.contains('\\')
	{
		return StatusCode::NOT_FOUND.into_response();
	}
	let file = std::path::Path::new(&state.inner.config.gateway_ui_dir).join(relative);
	let bytes = match std::fs::read(&file) {
		Ok(b) => b,
		Err(_) => return StatusCode::NOT_FOUND.into_response(),
	};
	let extension = file.extension().and_then(|x| x.to_str()).unwrap_or("");
	let content_type = match extension {
		"html" => "text/html; charset=utf-8",
		"js" => "text/javascript",
		"css" => "text/css",
		"svg" => "image/svg+xml",
		"webp" => "image/webp",
		"png" => "image/png",
		"ico" => "image/x-icon",
		"woff2" => "font/woff2",
		"woff" => "font/woff",
		"ttf" => "font/ttf",
		"json" => "application/json",
		_ => "application/octet-stream",
	};
	let body = if extension == "html" {
		Body::from(brand_html(&String::from_utf8_lossy(&bytes)))
	} else {
		Body::from(bytes)
	};
	let mut response = Response::new(body);
	response
		.headers_mut()
		.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
	if !cookie.is_empty() {
		response.headers_mut().insert(
			header::SET_COOKIE,
			session_cookie(
				cookie,
				state.inner.config.cookie_secure,
				state.inner.config.absolute,
			)
			.parse()
			.unwrap(),
		);
	}
	response
}

#[cfg(test)]
mod tests {
	use super::*;
	#[test]
	fn changes_require_each_specific_action_even_when_parent_is_added_or_removed() {
		let config = json!({"llm":{"models":[{"name":"m"}],"policies":{"apiKey":{"keys":["secret"]}}},"mcp":{"servers":[1]}});
		for (a, b) in [(json!({}), config.clone()), (config, json!({}))] {
			let actions = changed_actions(&a, &b);
			assert!(actions.contains(&Permission::EditGatewayModels));
			assert!(actions.contains(&Permission::EditGatewayKeys));
			assert!(actions.contains(&Permission::EditGatewayMcp));
		}
		assert_eq!(
			changed_actions(
				&json!({"llm":{"models":[]}}),
				&json!({"llm":{"models":[1]}})
			),
			vec![Permission::EditGatewayModels]
		);
	}
	#[test]
	fn proxy_never_exposes_arbitrary_admin_endpoints_or_unknown_methods() {
		assert_eq!(action(&Method::GET, "/debug/pprof"), None);
		assert_eq!(action(&Method::POST, "/api/logs/delete"), None);
		assert_eq!(action(&Method::DELETE, "/api/config"), None);
		assert_eq!(
			action(&Method::POST, "/api/logs/tail"),
			Some(Permission::ReadGatewayLogs)
		);
		for traversal in [
			"/api/config/resources/llm.model/../llm.apiKey/prod",
			"/api/config/resources/llm.model/%2e%2e/llm.apiKey/prod",
			"/api/config/resources/llm.model/%2E%2E/llm.apiKey/prod",
			"/api/config/resources/llm.model/a%2fb",
			"/api/config/resources/llm.model/a\\b",
			"/api/config/resources/llm.model/a%5cb",
			"/api/config/resources/llm.model/a%00b",
			"/ui/../debug/pprof",
			"/ui//debug/pprof",
			"/api/config/resources/llm.model/./prod",
		] {
			assert_eq!(
				action(&Method::PUT, traversal),
				None,
				"must reject PUT {traversal}"
			);
			assert_eq!(
				action(&Method::GET, traversal),
				None,
				"must reject GET {traversal}"
			);
		}
	}

	#[test]
	fn changed_actions_blocks_empty_object_type_swaps_and_exact_mcp_path() {
		assert_eq!(
			changed_actions(&json!({"mcp": {}}), &json!({"mcp": null})),
			vec![Permission::EditGatewayMcp]
		);
		assert_eq!(
			changed_actions(&json!({}), &json!({"mcp": {}})),
			vec![Permission::EditGatewayMcp]
		);
		assert_eq!(
			changed_actions(
				&json!({"llm": {"models": []}}),
				&json!({"llm": {"models": {}}})
			),
			vec![Permission::EditGatewayModels]
		);
	}

	#[test]
	fn changed_actions_matches_exact_segments_only() {
		assert_eq!(
			changed_actions(
				&json!({"llm": {"policies": {"apiKeyExtra": false}}}),
				&json!({"llm": {"policies": {"apiKeyExtra": true}}})
			),
			vec![Permission::EditGatewayPolicies]
		);
		assert_eq!(
			changed_actions(
				&json!({"llm": {"modelsMeta": "a"}}),
				&json!({"llm": {"modelsMeta": "b"}})
			),
			vec![Permission::EditGatewaySettings]
		);
		assert_eq!(
			changed_actions(
				&json!({"llm": {"policies": {"apiKey": {"keys": []}}}}),
				&json!({"llm": {"policies": {"apiKey": {"keys": ["k"]}}}})
			),
			vec![Permission::EditGatewayKeys]
		);
	}
}
