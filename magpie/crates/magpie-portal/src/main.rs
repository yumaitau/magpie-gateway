use std::time::Duration;

use magpie::identity::{
	BreakGlassConfig, OidcProviderKind, RoleMap, admin_password_problem, hash_password,
};

fn env(name: &str) -> Option<String> {
	std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn clean_trimmed(raw: Option<String>) -> Option<String> {
	raw
		.map(|value| value.trim().to_string())
		.filter(|value| !value.is_empty())
}

fn env_trimmed(name: &str) -> Option<String> {
	clean_trimmed(std::env::var(name).ok())
}

fn clean_secret(raw: Option<String>) -> Option<String> {
	raw
		.map(|value| value.trim_end_matches(['\r', '\n']).to_string())
		.filter(|value| !value.trim().is_empty())
}

fn env_secret(name: &str) -> Option<String> {
	clean_secret(std::env::var(name).ok())
}

fn flag(name: &str) -> bool {
	env_trimmed(name).as_deref() == Some("1")
}

fn fail(message: &str) -> ! {
	eprintln!("{message}");
	std::process::exit(1);
}

#[tokio::main]
async fn main() {
	let database = env_trimmed("MAGPIE_DATABASE_URL").unwrap_or_else(|| "magpie.sqlite".into());
	let demo = flag("MAGPIE_DEMO");
	let mock_idp = flag("MAGPIE_MOCK_IDP");
	let secret = magpie::resolve_session_secret(env_secret("MAGPIE_SESSION_SECRET").as_deref(), demo)
		.unwrap_or_else(|error| fail(&error.to_string()));

	// MAGPIE_ADMIN_PASSWORD turns on the local administrator. MAGPIE_BREAK_GLASS=1
	// is the older switch and now needs MAGPIE_BREAK_GLASS_PASSWORD as well.
	let mut break_glass = BreakGlassConfig::default();
	let password = match (
		env_secret("MAGPIE_ADMIN_PASSWORD"),
		flag("MAGPIE_BREAK_GLASS"),
	) {
		(Some(password), _) => {
			break_glass.username = env_trimmed("MAGPIE_ADMIN_USER").unwrap_or_else(|| "admin".into());
			Some(password)
		},
		(None, true) => Some(
			env_secret("MAGPIE_BREAK_GLASS_PASSWORD").unwrap_or_else(|| {
				fail(
					"MAGPIE_BREAK_GLASS=1 needs MAGPIE_BREAK_GLASS_PASSWORD. There is no default password.",
				)
			}),
		),
		(None, false) => None,
	};
	if let Some(password) = password {
		if let Some(problem) = admin_password_problem(&password) {
			fail(problem);
		}
		break_glass.enabled = true;
		break_glass.password_hash =
			hash_password(&password).unwrap_or_else(|error| fail(&error.to_string()));
	}

	// MAGPIE_ENTRA_TENANT_ID is a shortcut for the Entra v2.0 issuer.
	let (oidc_kind, issuer) = match (
		env_trimmed("MAGPIE_ENTRA_TENANT_ID"),
		env_trimmed("MAGPIE_OIDC_ISSUER"),
	) {
		(Some(tenant), _) => {
			if tenant.len() > 200
				|| tenant.contains("..")
				|| tenant
					.chars()
					.any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '\\'))
			{
				fail("MAGPIE_ENTRA_TENANT_ID is invalid.");
			}
			(OidcProviderKind::Entra, tenant)
		},
		(None, Some(issuer)) => {
			if let Err(msg) = magpie_portal::validate_http_url(&issuer) {
				fail(&format!("MAGPIE_OIDC_ISSUER is invalid: {msg}"));
			}
			(OidcProviderKind::Generic, issuer)
		},
		(None, None) if mock_idp => (
			OidcProviderKind::Generic,
			"https://login.example/mock".into(),
		),
		(None, None) => (OidcProviderKind::Generic, String::new()),
	};
	let client_id = env_trimmed("MAGPIE_OIDC_CLIENT_ID").unwrap_or_else(|| {
		if mock_idp {
			"magpie".into()
		} else {
			String::new()
		}
	});
	let mut role_map = RoleMap::default();
	role_map.extend_from(env_trimmed);

	let guardrail_mode = env_trimmed("MAGPIE_GUARDRAIL_MODE")
		.unwrap_or_else(|| "enforce".into())
		.parse::<magpie::guardrail::Mode>()
		.unwrap_or_else(|error| fail(&error.to_string()));
	println!(
		"Magpie initial guardrail mode (used only when unset): {}",
		guardrail_mode.as_str()
	);
	let gateway_admin_url = env_trimmed("MAGPIE_GATEWAY_ADMIN_URL").unwrap_or_default();
	if !gateway_admin_url.is_empty()
		&& let Err(msg) = magpie_portal::validate_http_url(&gateway_admin_url)
	{
		fail(&format!("MAGPIE_GATEWAY_ADMIN_URL is invalid: {msg}"));
	}
	let public_url = env_trimmed("MAGPIE_PUBLIC_URL").unwrap_or_default();
	if !public_url.is_empty()
		&& let Err(msg) = magpie_portal::validate_http_url(&public_url)
	{
		fail(&format!("MAGPIE_PUBLIC_URL is invalid: {msg}"));
	}
	let mut bootstrap_models = Vec::new();
	for item in env("MAGPIE_BOOTSTRAP_MODELS")
		.unwrap_or_default()
		.split(',')
	{
		let trimmed = item.trim();
		if trimmed.is_empty() {
			continue;
		}
		match trimmed.split_once('=') {
			Some((name, region)) if !name.trim().is_empty() && !region.trim().is_empty() => {
				bootstrap_models.push((name.trim().to_string(), region.trim().to_string()));
			},
			_ => {
				eprintln!(
					"warning: ignoring malformed MAGPIE_BOOTSTRAP_MODELS entry (expected name=region): {trimmed}"
				);
			},
		}
	}
	let config = magpie_portal::Config {
		gateway_ui_dir: env_trimmed("MAGPIE_GATEWAY_UI_DIR").unwrap_or_default(),
		gateway_admin_url,
		guardrail_mode,
		database_path: database,
		cookie_secure: env_trimmed("MAGPIE_COOKIE_SECURE").as_deref() != Some("0"),
		demo,
		seed_examples: flag("MAGPIE_SEED_EXAMPLES"),
		mock_idp,
		oidc_kind,
		issuer,
		audience: env_trimmed("MAGPIE_OIDC_AUDIENCE").unwrap_or_else(|| client_id.clone()),
		client_id,
		client_secret: env_secret("MAGPIE_OIDC_CLIENT_SECRET").unwrap_or_default(),
		public_url,
		role_map,
		webhook_token: env_secret("MAGPIE_WEBHOOK_TOKEN").unwrap_or_default(),
		otlp_token: env_secret("MAGPIE_OTLP_TOKEN").unwrap_or_default(),
		bootstrap_models,
		bootstrap_protected: env("MAGPIE_APPROVED_PROTECTED")
			.unwrap_or_default()
			.split(',')
			.map(|item| item.trim().to_string())
			.filter(|item| !item.is_empty())
			.collect(),
		bootstrap_owner: env_trimmed("MAGPIE_BOOTSTRAP_OWNER").unwrap_or_default(),
		hmac_secret: secret.clone(),
		session_secret: secret,
		scim_token: env_secret("MAGPIE_SCIM_TOKEN").unwrap_or_default(),
		break_glass,
		idle: Duration::from_secs(30 * 60),
		absolute: Duration::from_secs(12 * 60 * 60),
		listen: env_trimmed("MAGPIE_LISTEN").unwrap_or_else(|| "127.0.0.1:8088".into()),
	};
	if !config.oidc_enabled() && !config.break_glass.enabled && !demo {
		fail(
			"No way to sign in. Set MAGPIE_ADMIN_PASSWORD, or MAGPIE_OIDC_ISSUER (or MAGPIE_ENTRA_TENANT_ID) with MAGPIE_OIDC_CLIENT_ID.",
		);
	}
	let listen = config.listen.clone();
	let state = magpie_portal::state(config)
		.unwrap_or_else(|error| fail(&format!("Could not initialise database: {error}")));
	magpie_portal::alerts::start(state.clone());
	magpie_portal::model_catalog::start(state.clone());
	magpie_portal::otlp::start(state.clone());
	magpie_portal::siem::start(state.clone());
	let app = magpie_portal::router(state);
	let listener = tokio::net::TcpListener::bind(&listen)
		.await
		.unwrap_or_else(|error| fail(&format!("Could not bind {listen}: {error}")));
	println!(
		"Magpie Gateway portal listening on {}",
		listener.local_addr().expect("addr")
	);
	axum::serve(listener, app)
		.with_graceful_shutdown(shutdown_signal())
		.await
		.expect("serve");
}

async fn shutdown_signal() {
	let ctrl_c = async {
		let _ = tokio::signal::ctrl_c().await;
	};
	#[cfg(unix)]
	let terminate = async {
		if let Ok(mut sigterm) =
			tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
		{
			sigterm.recv().await;
		} else {
			std::future::pending::<()>().await;
		}
	};
	#[cfg(not(unix))]
	let terminate = std::future::pending::<()>();
	tokio::select! {
		() = ctrl_c => {},
		() = terminate => {},
	}
	println!("Magpie Gateway portal shutting down cleanly.");
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn env_helpers_trim_config_and_strip_secret_newlines() {
		assert_eq!(
			clean_trimmed(Some("  client-1 \n".into())),
			Some("client-1".into())
		);
		assert_eq!(clean_trimmed(Some("  \t\n ".into())), None);
		assert_eq!(clean_trimmed(None), None);

		assert_eq!(
			clean_secret(Some("tok-with-trailing-lf\r\n".into())),
			Some("tok-with-trailing-lf".into())
		);
		assert_eq!(clean_secret(Some("   \n".into())), None);
		assert_eq!(
			clean_secret(Some(" leading-space-kept\n".into())),
			Some(" leading-space-kept".into())
		);
	}
}
