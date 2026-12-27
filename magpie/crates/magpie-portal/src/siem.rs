//! UI-configured SIEM sinks (Microsoft Sentinel Logs Ingestion API, OTLP, Splunk HEC, Syslog)
//! plus downloadable Microsoft Sentinel DCR schema & KQL analytics pack.
use super::*;
use magpie::sinks::{AuditSink, SinkStatus};

const BATCH: usize = 512;

fn is_retryable_status(code: u16) -> bool {
	code == 408 || code == 429 || (500..=599).contains(&code)
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
	(status, Json(json!({ "error": message.into() }))).into_response()
}

pub(super) fn routes() -> Router<AppState> {
	Router::new()
		.route("/api/magpie/sinks", get(list_sinks).post(save_sink))
		.route("/api/magpie/sinks/{id}/delete", post(delete_sink))
		.route("/api/magpie/sinks/{id}/test", post(test_sink))
		.route("/api/magpie/sinks/sentinel-pack", get(sentinel_pack))
}

pub fn start(state: AppState) {
	tokio::spawn(async move {
		loop {
			if let Err(err) = deliver_all(&state).await {
				eprintln!("SIEM sink worker: {err}");
			}
			tokio::time::sleep(Duration::from_secs(5)).await;
		}
	});
}

async fn deliver_all(state: &AppState) -> Result<(), String> {
	let sinks = {
		let store = state.inner.store.lock().expect("db");
		store.audit_sinks().map_err(|e| e.to_string())?
	};
	for sink in sinks.into_iter().filter(|s| s.enabled) {
		let batch = {
			let store = state.inner.store.lock().expect("db");
			store
				.audit_sink_batch(&sink.id, BATCH)
				.map_err(|e| e.to_string())?
		};
		let Some(&(last_pos, _)) = batch.last() else {
			continue;
		};
		let events: Vec<AuditEvent> = batch.into_iter().map(|(_, ev)| ev).collect();
		match send_batch(&state.inner.gateway_client, &sink, &events).await {
			Ok(()) => {
				let _ = state
					.inner
					.store
					.lock()
					.expect("db")
					.audit_sink_record_result(&sink.id, Some(last_pos), events.len(), None);
			},
			Err((retryable, msg)) => {
				let advance = if retryable { None } else { Some(last_pos) };
				let _ = state
					.inner
					.store
					.lock()
					.expect("db")
					.audit_sink_record_result(&sink.id, advance, 0, Some(&msg));
			},
		}
	}
	Ok(())
}

fn managed_identity_request(
	identity_endpoint: Option<&str>,
	identity_header: Option<&str>,
	sink_client_id: &str,
	env_client_id: Option<&str>,
) -> Result<(String, &'static str, String), (bool, String)> {
	let client_id = {
		let explicit = sink_client_id.trim();
		if !explicit.is_empty() {
			explicit
		} else {
			env_client_id.map(str::trim).unwrap_or("")
		}
	};
	if let Some(raw_endpoint) = identity_endpoint.map(str::trim).filter(|v| !v.is_empty()) {
		let secret_header = identity_header
			.map(str::trim)
			.filter(|v| !v.is_empty())
			.ok_or_else(|| {
				(
					false,
					"Azure Managed Identity IDENTITY_ENDPOINT is set without IDENTITY_HEADER.".to_string(),
				)
			})?;
		let mut url = validate_http_url(raw_endpoint).map_err(|_| {
			(
				false,
				"Azure Managed Identity IDENTITY_ENDPOINT is not a valid HTTP URL.".to_string(),
			)
		})?;
		{
			let mut pairs = url.query_pairs_mut();
			pairs.append_pair("api-version", "2019-08-01");
			pairs.append_pair("resource", "https://monitor.azure.com/");
			if !client_id.is_empty() {
				pairs.append_pair("client_id", client_id);
			}
		}
		return Ok((
			url.to_string(),
			"X-IDENTITY-HEADER",
			secret_header.to_string(),
		));
	}

	let mut url =
		reqwest::Url::parse("http://169.254.169.254/metadata/identity/oauth2/token").expect("imds url");
	{
		let mut pairs = url.query_pairs_mut();
		pairs.append_pair("api-version", "2018-02-01");
		pairs.append_pair("resource", "https://monitor.azure.com/");
		if !client_id.is_empty() {
			pairs.append_pair("client_id", client_id);
		}
	}
	Ok((url.to_string(), "Metadata", "true".to_string()))
}

async fn fetch_managed_identity_token(
	client: &reqwest::Client,
	identity_endpoint: Option<&str>,
	identity_header: Option<&str>,
	sink_client_id: &str,
	env_client_id: Option<&str>,
) -> Result<String, (bool, String)> {
	let (url, header_name, header_value) = managed_identity_request(
		identity_endpoint,
		identity_header,
		sink_client_id,
		env_client_id,
	)?;
	let resp = client
		.get(&url)
		.header(header_name, header_value)
		.timeout(Duration::from_secs(8))
		.send()
		.await
		.map_err(|_| {
			(
				true,
				"Azure Managed Identity endpoint unreachable.".to_string(),
			)
		})?;
	if !resp.status().is_success() {
		return Err((
			true,
			format!(
				"Managed Identity token returned HTTP {}",
				resp.status().as_u16()
			),
		));
	}
	let bytes = crate::read_body_limited(resp, 256 * 1024)
		.await
		.map_err(|_| {
			(
				true,
				"Managed Identity token response unreadable.".to_string(),
			)
		})?;
	let body: Value = serde_json::from_slice(&bytes)
		.map_err(|_| (true, "Invalid Managed Identity token JSON.".to_string()))?;
	body["access_token"]
		.as_str()
		.map(str::to_string)
		.ok_or_else(|| {
			(
				true,
				"Managed Identity response missing access_token.".to_string(),
			)
		})
}

async fn acquire_sentinel_token(
	client: &reqwest::Client,
	sink: &AuditSink,
) -> Result<String, (bool, String)> {
	if sink.auth_mode == "managed-identity" {
		let identity_endpoint = std::env::var("IDENTITY_ENDPOINT").ok();
		let identity_header = std::env::var("IDENTITY_HEADER").ok();
		let env_client_id = std::env::var("AZURE_CLIENT_ID").ok();
		return fetch_managed_identity_token(
			client,
			identity_endpoint.as_deref(),
			identity_header.as_deref(),
			&sink.client_id,
			env_client_id.as_deref(),
		)
		.await;
	}

	if sink.tenant_id.trim().is_empty()
		|| sink.client_id.trim().is_empty()
		|| sink.secret.trim().is_empty()
	{
		return Err((
			false,
			"Sentinel client-credentials auth requires tenant ID, client ID, and client secret."
				.to_string(),
		));
	}
	let token_url = format!(
		"https://login.microsoftonline.com/{}/oauth2/v2.0/token",
		sink.tenant_id.trim()
	);
	let resp = client
		.post(&token_url)
		.timeout(Duration::from_secs(10))
		.form(&[
			("grant_type", "client_credentials"),
			("client_id", sink.client_id.trim()),
			("client_secret", sink.secret.trim()),
			("scope", "https://monitor.azure.com/.default"),
		])
		.send()
		.await
		.map_err(|_| {
			(
				true,
				"Microsoft Entra token endpoint unreachable.".to_string(),
			)
		})?;
	if !resp.status().is_success() {
		let code = resp.status().as_u16();
		return Err((
			is_retryable_status(code),
			format!("Entra token endpoint returned HTTP {code}"),
		));
	}
	let bytes = crate::read_body_limited(resp, 256 * 1024)
		.await
		.map_err(|_| (true, "Entra token response unreadable.".to_string()))?;
	let body: Value = serde_json::from_slice(&bytes)
		.map_err(|_| (true, "Invalid Entra token response.".to_string()))?;
	body["access_token"]
		.as_str()
		.map(str::to_string)
		.ok_or_else(|| {
			(
				true,
				"Entra token response missing access_token.".to_string(),
			)
		})
}

async fn send_batch(
	client: &reqwest::Client,
	sink: &AuditSink,
	events: &[AuditEvent],
) -> Result<(), (bool, String)> {
	match sink.kind.as_str() {
		"sentinel" => {
			let token = acquire_sentinel_token(client, sink).await?;
			let stream = if sink.stream_name.trim().is_empty() {
				"Custom-MagpieAudit_CL"
			} else {
				sink.stream_name.trim()
			};
			let url = format!(
				"{}/dataCollectionRules/{}/streams/{}?api-version=2023-01-01",
				sink.endpoint.trim().trim_end_matches('/'),
				sink.dcr_immutable_id.trim(),
				stream
			);
			let records: Vec<Value> = events
				.iter()
				.map(|e| magpie::sinks::sentinel_record(e, sink.capture_payloads))
				.collect();
			let resp = client
				.post(&url)
				.bearer_auth(&token)
				.timeout(Duration::from_secs(15))
				.json(&records)
				.send()
				.await
				.map_err(|_| {
					(
						true,
						"Microsoft Sentinel DCE endpoint unreachable.".to_string(),
					)
				})?;
			let code = resp.status().as_u16();
			if resp.status().is_success() {
				Ok(())
			} else {
				Err((
					is_retryable_status(code),
					format!("Sentinel Logs Ingestion API returned HTTP {code}"),
				))
			}
		},
		"otlp" => {
			let mut req = client
				.post(sink.endpoint.trim())
				.timeout(Duration::from_secs(15))
				.json(&magpie::sinks::otlp_logs(events, sink.capture_payloads));
			if !sink.secret.trim().is_empty() {
				req = req.bearer_auth(sink.secret.trim());
			}
			let resp = req
				.send()
				.await
				.map_err(|_| (true, "OTLP collector unreachable.".to_string()))?;
			let code = resp.status().as_u16();
			if resp.status().is_success() {
				Ok(())
			} else {
				Err((
					is_retryable_status(code),
					format!("OTLP endpoint returned HTTP {code}"),
				))
			}
		},
		"splunk" => {
			let payload = events
				.iter()
				.map(|e| magpie::sinks::splunk_hec(e, sink.capture_payloads).to_string())
				.collect::<Vec<_>>()
				.join("\n");
			let mut req = client
				.post(sink.endpoint.trim())
				.timeout(Duration::from_secs(15))
				.header(header::CONTENT_TYPE, "application/json")
				.body(payload);
			if !sink.secret.trim().is_empty() {
				req = req.header(
					header::AUTHORIZATION,
					format!("Splunk {}", sink.secret.trim()),
				);
			}
			let resp = req
				.send()
				.await
				.map_err(|_| (true, "Splunk HEC endpoint unreachable.".to_string()))?;
			let code = resp.status().as_u16();
			if resp.status().is_success() {
				Ok(())
			} else {
				Err((
					is_retryable_status(code),
					format!("Splunk HEC returned HTTP {code}"),
				))
			}
		},
		"syslog" => {
			let payload = events
				.iter()
				.map(magpie::sinks::syslog_line)
				.collect::<Vec<_>>()
				.join("\n");
			let mut req = client
				.post(sink.endpoint.trim())
				.timeout(Duration::from_secs(15))
				.header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
				.body(payload);
			if !sink.secret.trim().is_empty() {
				req = req.bearer_auth(sink.secret.trim());
			}
			let resp = req
				.send()
				.await
				.map_err(|_| (true, "Syslog ingest endpoint unreachable.".to_string()))?;
			let code = resp.status().as_u16();
			if resp.status().is_success() {
				Ok(())
			} else {
				Err((
					is_retryable_status(code),
					format!("Syslog ingest returned HTTP {code}"),
				))
			}
		},
		_ => Err((false, "Unsupported sink kind.".to_string())),
	}
}

fn public_sink(sink: &AuditSink, status: Option<&SinkStatus>) -> Value {
	json!({
		"id": sink.id,
		"name": sink.name,
		"kind": sink.kind,
		"enabled": sink.enabled,
		"capturePayloads": sink.capture_payloads,
		"endpoint": sink.endpoint,
		"dcrImmutableId": sink.dcr_immutable_id,
		"streamName": sink.stream_name,
		"authMode": sink.auth_mode,
		"tenantId": sink.tenant_id,
		"clientId": sink.client_id,
		"hasSecret": !sink.secret.is_empty(),
		"status": status.map(|s| json!({
			"position": s.position,
			"lastOkAt": s.last_ok_at,
			"lastError": s.last_error,
			"sentCount": s.sent_count,
		})).unwrap_or_else(|| json!({
			"position": 0,
			"lastOkAt": "",
			"lastError": "",
			"sentCount": 0,
		})),
	})
}

async fn list_sinks(State(state): State<AppState>, headers: HeaderMap) -> Response {
	let session = match require(&state, &headers, Permission::ReadSettings) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let can_manage = access::allows(&state, &session, Permission::ManageSettings);
	let store = state.inner.store.lock().expect("db");
	let sinks = store.audit_sinks().unwrap_or_default();
	let statuses = store.audit_sink_statuses().unwrap_or_default();
	drop(store);
	let list: Vec<Value> = sinks
		.iter()
		.map(|s| {
			let st = statuses.iter().find(|item| item.sink_id == s.id);
			public_sink(s, st)
		})
		.collect();
	let env_otlp = std::env::var("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")
		.or_else(|_| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT"))
		.ok()
		.filter(|v| !v.trim().is_empty())
		.is_some();
	Json(json!({
		"sinks": list,
		"envOtlpConfigured": env_otlp,
		"canManage": can_manage,
	}))
	.into_response()
}

fn is_safe_url_segment(value: &str) -> bool {
	let trimmed = value.trim();
	!trimmed.is_empty()
		&& trimmed.len() <= 200
		&& !trimmed.contains("..")
		&& trimmed
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_sink(sink: &AuditSink) -> Result<(), &'static str> {
	if sink.name.trim().is_empty() || sink.name.len() > 100 || sink.name.chars().any(char::is_control)
	{
		return Err("Enter a sink name (up to 100 characters, no control characters).");
	}
	if !matches!(
		sink.kind.as_str(),
		"sentinel" | "otlp" | "splunk" | "syslog"
	) {
		return Err("Choose sentinel, otlp, splunk, or syslog.");
	}
	let url = validate_http_url(&sink.endpoint)?;
	if sink.kind == "sentinel" && url.query().is_some() {
		return Err("Microsoft Sentinel DCE endpoint must not include query parameters.");
	}
	if sink.secret.len() > 8192 || sink.secret.chars().any(|c| c.is_control() || !c.is_ascii()) {
		return Err("Sink secret must be valid printable ASCII (up to 8192 characters).");
	}
	if sink.kind == "sentinel" {
		if !is_safe_url_segment(&sink.dcr_immutable_id) {
			return Err("Microsoft Sentinel requires a valid Data Collection Rule (DCR) immutable ID.");
		}
		if !sink.stream_name.trim().is_empty() && !is_safe_url_segment(&sink.stream_name) {
			return Err("Microsoft Sentinel stream name contains invalid characters.");
		}
		if !matches!(
			sink.auth_mode.as_str(),
			"managed-identity" | "client-credentials"
		) {
			return Err("Choose managed-identity or client-credentials authentication for Sentinel.");
		}
		if sink.auth_mode == "managed-identity"
			&& !sink.client_id.trim().is_empty()
			&& !is_safe_url_segment(&sink.client_id)
		{
			return Err("Managed Identity client ID contains invalid characters.");
		}
		if sink.auth_mode == "client-credentials"
			&& (!is_safe_url_segment(&sink.tenant_id) || !is_safe_url_segment(&sink.client_id))
		{
			return Err(
				"Client credentials authentication requires a valid Entra tenant ID and client ID.",
			);
		}
	}
	Ok(())
}

async fn save_sink(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(mut sink): Json<AuditSink>,
) -> Response {
	let session = match require(&state, &headers, Permission::ManageSettings) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let is_new = sink.id.trim().is_empty();
	if is_new {
		sink.id = magpie::new_id();
	} else if !is_safe_url_segment(&sink.id) {
		return json_error(
			StatusCode::BAD_REQUEST,
			"Sink ID contains invalid characters.",
		);
	} else {
		sink.id = sink.id.trim().to_string();
	}
	sink.name = sink.name.trim().to_string();
	sink.kind = sink.kind.trim().to_string();
	sink.endpoint = sink.endpoint.trim().to_string();
	sink.dcr_immutable_id = sink.dcr_immutable_id.trim().to_string();
	sink.stream_name = sink.stream_name.trim().to_string();
	sink.auth_mode = sink.auth_mode.trim().to_string();
	sink.tenant_id = sink.tenant_id.trim().to_string();
	sink.client_id = sink.client_id.trim().to_string();
	sink.secret = sink.secret.trim().to_string();
	if sink.kind == "sentinel" {
		if sink.stream_name.trim().is_empty() {
			sink.stream_name = "Custom-MagpieAudit_CL".into();
		}
		if sink.auth_mode.trim().is_empty() {
			sink.auth_mode = "managed-identity".into();
		}
		if sink.auth_mode == "managed-identity" {
			sink.tenant_id.clear();
			sink.secret.clear();
		}
	} else {
		sink.dcr_immutable_id.clear();
		sink.stream_name.clear();
		sink.auth_mode.clear();
		sink.tenant_id.clear();
		sink.client_id.clear();
	}
	if let Err(msg) = validate_sink(&sink) {
		return json_error(StatusCode::BAD_REQUEST, msg);
	}
	let store = state.inner.store.lock().expect("db");
	let existing = store.audit_sinks().unwrap_or_default();
	let prior = existing.iter().find(|item| item.id == sink.id);
	if prior.is_none() && existing.len() >= 20 {
		return json_error(StatusCode::BAD_REQUEST, "Limit of 20 SIEM sinks reached.");
	}
	if sink.kind == "sentinel"
		&& sink.auth_mode == "client-credentials"
		&& sink.secret.trim().is_empty()
		&& prior.is_none_or(|prev| {
			prev.kind != sink.kind || prev.auth_mode != sink.auth_mode || prev.secret.trim().is_empty()
		}) {
		return json_error(
			StatusCode::BAD_REQUEST,
			"Client credentials authentication requires a client secret.",
		);
	}
	if store
		.save_audit_sink(&sink, session_actor(&session))
		.is_err()
	{
		return json_error(
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not save SIEM audit sink.",
		);
	}
	let saved = store
		.audit_sinks()
		.unwrap_or_default()
		.into_iter()
		.find(|item| item.id == sink.id)
		.unwrap_or(sink);
	let statuses = store.audit_sink_statuses().unwrap_or_default();
	let st = statuses.iter().find(|item| item.sink_id == saved.id);
	Json(public_sink(&saved, st)).into_response()
}

async fn delete_sink(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	let session = match require(&state, &headers, Permission::ManageSettings) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let store = state.inner.store.lock().expect("db");
	let exists = store
		.audit_sinks()
		.unwrap_or_default()
		.iter()
		.any(|item| item.id == id);
	if !exists {
		return json_error(StatusCode::NOT_FOUND, "Sink not found.");
	}
	if store
		.delete_audit_sink(&id, session_actor(&session))
		.is_err()
	{
		return json_error(
			StatusCode::INTERNAL_SERVER_ERROR,
			"Could not delete SIEM audit sink.",
		);
	}
	Json(json!({ "deleted": id })).into_response()
}

async fn test_sink(
	State(state): State<AppState>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	let session = match require(&state, &headers, Permission::ManageSettings) {
		Ok(s) => s,
		Err(r) => return r,
	};
	let sink = {
		let store = state.inner.store.lock().expect("db");
		store
			.audit_sinks()
			.unwrap_or_default()
			.into_iter()
			.find(|item| item.id == id)
	};
	let Some(sink) = sink else {
		return json_error(StatusCode::NOT_FOUND, "Sink not found.");
	};
	let sample = AuditEvent::new(
		"sinks",
		session_actor(&session),
		"magpie-test",
		"synthetic_test",
		"none",
		"allow",
		"Synthetic SIEM connectivity test from Magpie Gateway.",
		json!({"synthetic": true}),
	);
	match send_batch(&state.inner.gateway_client, &sink, &[sample]).await {
		Ok(()) => Json(json!({
			"ok": true,
			"message": format!("Delivered synthetic test event to '{}'.", sink.name)
		}))
		.into_response(),
		Err((_, err)) => Json(json!({
			"ok": false,
			"error": err,
		}))
		.into_response(),
	}
}

async fn sentinel_pack(State(state): State<AppState>, headers: HeaderMap) -> Response {
	if let Err(r) = require(&state, &headers, Permission::ReadSettings) {
		return r;
	}
	let pack = json!({
		"schema": "magpie.sentinel-pack.v1",
		"tableName": "MagpieAudit_CL",
		"streamName": "Custom-MagpieAudit_CL",
		"dataCollectionRuleStreamDeclaration": {
			"Custom-MagpieAudit_CL": {
				"columns": [
					{ "name": "TimeGenerated", "type": "datetime" },
					{ "name": "EventId", "type": "string" },
					{ "name": "Kind", "type": "string" },
					{ "name": "Actor", "type": "string" },
					{ "name": "AgentId", "type": "string" },
					{ "name": "Tool", "type": "string" },
					{ "name": "Model", "type": "string" },
					{ "name": "Decision", "type": "string" },
					{ "name": "Reason", "type": "string" },
					{ "name": "Detail", "type": "dynamic" }
				]
			}
		},
		"kqlAnalyticsRules": [
			{
				"id": "after-hours",
				"name": "Magpie: After-hours AI gateway activity",
				"query": include_str!("../../../../detections/sentinel/after-hours.kql")
			},
			{
				"id": "blocked-destination",
				"name": "Magpie: Blocked non-sovereign or unapproved destination",
				"query": include_str!("../../../../detections/sentinel/blocked-destination.kql")
			},
			{
				"id": "credential-in-arguments",
				"name": "Magpie: Credential detected in prompt or tool arguments",
				"query": include_str!("../../../../detections/sentinel/credential-in-arguments.kql")
			},
			{
				"id": "dlp-block-spike",
				"name": "Magpie: Spike in Australian DLP blocks",
				"query": include_str!("../../../../detections/sentinel/dlp-block-spike.kql")
			},
			{
				"id": "tool-call-spree",
				"name": "Magpie: Agent tool call rate-limit spree",
				"query": include_str!("../../../../detections/sentinel/tool-call-spree.kql")
			},
			{
				"id": "unapproved-tool",
				"name": "Magpie: Attempt to invoke unapproved MCP tool",
				"query": include_str!("../../../../detections/sentinel/unapproved-tool.kql")
			}
		]
	});
	(
		[
			(header::CONTENT_TYPE, "application/json; charset=utf-8"),
			(
				header::CONTENT_DISPOSITION,
				"attachment; filename=\"magpie-sentinel-pack.json\"",
			),
			(header::CACHE_CONTROL, "no-store"),
		],
		serde_json::to_string_pretty(&pack).unwrap_or_default(),
	)
		.into_response()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn retryable_status_covers_timeout_rate_limit_and_5xx() {
		for code in [408, 429, 500, 502, 503, 504, 599] {
			assert!(is_retryable_status(code), "expected {code} to retry");
		}
		for code in [200, 400, 401, 403, 404, 422] {
			assert!(!is_retryable_status(code), "expected {code} not to retry");
		}
	}

	#[test]
	fn validate_sink_rejects_control_characters() {
		let mut sink = AuditSink {
			id: "sink-1".into(),
			name: "SIEM".into(),
			kind: "otlp".into(),
			enabled: true,
			endpoint: "https://collector.example.gov.au/v1/logs".into(),
			secret: "valid-token".into(),
			..Default::default()
		};
		assert!(validate_sink(&sink).is_ok());
		sink.name = "Bad\x00Name".into();
		assert!(validate_sink(&sink).is_err());
		sink.name = "SIEM".into();
		sink.secret = "tok\x00en".into();
		assert!(validate_sink(&sink).is_err());

		let mut sentinel = AuditSink {
			id: "sentinel-1".into(),
			name: "Sentinel AU".into(),
			kind: "sentinel".into(),
			enabled: true,
			endpoint: "https://dce.australiaeast-1.ingest.monitor.azure.com".into(),
			dcr_immutable_id: "dcr-0123456789abcdef0123456789abcdef".into(),
			stream_name: "Custom-MagpieAudit_CL".into(),
			auth_mode: "managed-identity".into(),
			..Default::default()
		};
		assert!(validate_sink(&sentinel).is_ok());
		sentinel.endpoint = "https://dce.australiaeast-1.ingest.monitor.azure.com?foo=bar".into();
		assert!(validate_sink(&sentinel).is_err());

		// Non-ASCII tokens are rejected at save time so HTTP Authorization headers cannot fail later.
		sink.secret = "token-with-non-ascii-£".into();
		assert!(validate_sink(&sink).is_err());
	}

	#[tokio::test]
	async fn managed_identity_supports_aca_identity_endpoint_and_imds_fallback() {
		// 1. IMDS fallback when IDENTITY_ENDPOINT is unset, falling back to AZURE_CLIENT_ID.
		let (imds_url, imds_hdr, imds_val) =
			managed_identity_request(None, None, "", Some("env-uami-1")).unwrap();
		assert!(imds_url.starts_with("http://169.254.169.254/metadata/identity/oauth2/token?"));
		assert!(imds_url.contains("api-version=2018-02-01"));
		assert!(imds_url.contains("client_id=env-uami-1"));
		assert_eq!(imds_hdr, "Metadata");
		assert_eq!(imds_val, "true");

		// Explicit sink client_id overrides AZURE_CLIENT_ID.
		let (override_url, _, _) =
			managed_identity_request(None, None, "explicit-uami", Some("env-uami-1")).unwrap();
		assert!(override_url.contains("client_id=explicit-uami"));
		assert!(!override_url.contains("env-uami-1"));

		// 2. Missing IDENTITY_HEADER fails fast without retrying.
		let (retryable, _) =
			managed_identity_request(Some("http://127.0.0.1:42356/msi/token"), None, "", None)
				.unwrap_err();
		assert!(!retryable);

		// 3. Azure Container Apps / App Service IDENTITY_ENDPOINT sends X-IDENTITY-HEADER.
		let app = Router::new().route(
			"/msi/token",
			get(
				|headers: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
					if headers
						.get("x-identity-header")
						.and_then(|v| v.to_str().ok())
						!= Some("aca-secret")
					{
						return (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response();
					}
					if q.get("api-version").map(String::as_str) != Some("2019-08-01")
						|| q.get("resource").map(String::as_str) != Some("https://monitor.azure.com/")
						|| q.get("client_id").map(String::as_str) != Some("uami-123")
					{
						return (StatusCode::BAD_REQUEST, Json(json!({}))).into_response();
					}
					Json(json!({"access_token": "aca-monitor-token"})).into_response()
				},
			),
		);
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let endpoint = format!("http://{}/msi/token", listener.local_addr().unwrap());
		let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

		let token = fetch_managed_identity_token(
			&reqwest::Client::new(),
			Some(&endpoint),
			Some("aca-secret"),
			"",
			Some("uami-123"),
		)
		.await
		.unwrap();
		assert_eq!(token, "aca-monitor-token");
		server.abort();
	}
}
