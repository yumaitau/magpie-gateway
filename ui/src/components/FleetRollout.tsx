import { useState } from 'react';

import { Panel, StatusBanner } from '@/components/Primitives';

function triggerDownload(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
	const blob = new Blob([content], { type: mime });
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	document.body.appendChild(a);
	a.click();
	a.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function psSingleQuote(value: string): string {
	return `'${value.replace(/'/g, "''")}'`;
}

function resolveGatewayBase(raw: string): {
	base: string;
	hostname: string;
	usedFallback: boolean;
} {
	const trimmed = raw.trim();
	const tryParse = (candidate: string) => {
		try {
			const parsed = new URL(candidate);
			if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
			if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
			const cleanPath = parsed.pathname.replace(/\/+$/, '');
			const base = `${parsed.origin}${cleanPath}`;
			if (/[\r\n\t\0]/.test(base)) return null;
			return { base, hostname: parsed.hostname };
		} catch {
			return null;
		}
	};
	if (trimmed) {
		const valid = tryParse(trimmed);
		if (valid) return { ...valid, usedFallback: false };
		const fallback = tryParse(window.location.origin) ?? {
			base: 'https://magpie.agency.gov.au',
			hostname: 'magpie.agency.gov.au'
		};
		return { ...fallback, usedFallback: true };
	}
	const origin = tryParse(window.location.origin) ?? {
		base: 'https://magpie.agency.gov.au',
		hostname: 'magpie.agency.gov.au'
	};
	return { ...origin, usedFallback: false };
}

export function FleetRolloutPanel(props: { baseUrl: string }) {
	const { base: cleanBase, hostname, usedFallback } = resolveGatewayBase(props.baseUrl);
	const [agent, setAgent] = useState<'claude' | 'codex' | 'copilot'>('claude');

	const claudeManagedJson = JSON.stringify(
		{
			env: {
				ANTHROPIC_BASE_URL: cleanBase,
				DISABLE_TELEMETRY: '1'
			},
			allowManagedMcpServersOnly: true,
			allowedMcpServers: [{ serverUrl: `${cleanBase}/mcp` }]
		},
		null,
		2
	);

	const claudeIntuneRemediate = `# Microsoft Intune Remediation Script - Claude Code Managed Settings
# Deploy via Intune -> Devices -> Scripts and remediations (Run as System, 64-bit)
$ErrorActionPreference = 'Stop'
$Dir = 'C:\\Program Files\\ClaudeCode'
$Path = Join-Path $Dir 'managed-settings.json'
$Json = @'
${claudeManagedJson}
'@
New-Item -ItemType Directory -Path $Dir -Force | Out-Null
Set-Content -Path $Path -Value $Json -Encoding UTF8
$RegPath = 'HKLM:\\SOFTWARE\\Policies\\ClaudeCode'
New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name 'Settings' -Value $Json -Type String
Write-Output (${psSingleQuote(`Applied Magpie managed settings for Claude Code -> ${cleanBase}`)})
`;

	const claudeIntuneDetect = `# Microsoft Intune Detection Script - Claude Code Managed Settings
$Path = 'C:\\Program Files\\ClaudeCode\\managed-settings.json'
if (-not (Test-Path $Path)) { exit 1 }
$Raw = Get-Content $Path -Raw
if ($Raw -match [regex]::Escape(${psSingleQuote(cleanBase)})) { exit 0 }
exit 1
`;

	const codexReqToml = `# Enforced Codex CLI requirements - %ProgramData%\\OpenAI\\Codex\\requirements.toml
[mcp_servers.magpie]
identity = { url = ${JSON.stringify(`${cleanBase}/mcp`)} }
`;

	const codexIntuneRemediate = `# Microsoft Intune Remediation Script - Codex CLI Enforced Requirements
$ErrorActionPreference = 'Stop'
$Dir = Join-Path $env:ProgramData 'OpenAI\\Codex'
$Path = Join-Path $Dir 'requirements.toml'
$Toml = @'
${codexReqToml}
'@
New-Item -ItemType Directory -Path $Dir -Force | Out-Null
Set-Content -Path $Path -Value $Toml -Encoding UTF8
Write-Output (${psSingleQuote(`Applied Magpie Codex requirements -> ${cleanBase}/mcp`)})
`;

	const codexIntuneDetect = `# Microsoft Intune Detection Script - Codex CLI Enforced Requirements
$Path = Join-Path $env:ProgramData 'OpenAI\\Codex\\requirements.toml'
if (-not (Test-Path $Path)) { exit 1 }
$Raw = Get-Content $Path -Raw
if ($Raw -match [regex]::Escape(${psSingleQuote(`${cleanBase}/mcp`)})) { exit 0 }
exit 1
`;

	const copilotManagedJson = JSON.stringify(
		{
			ChatMCP: 'registryOnly',
			allowedMcpServers: [{ serverUrl: `${cleanBase}/mcp` }]
		},
		null,
		2
	);

	const copilotIntuneRemediate = `# Microsoft Intune Remediation Script - GitHub Copilot & VS Code Managed MCP Policy
$ErrorActionPreference = 'Stop'
$Dir = Join-Path $env:ProgramFiles 'GitHubCopilot'
$Path = Join-Path $Dir 'managed-settings.json'
$Json = @'
${copilotManagedJson}
'@
New-Item -ItemType Directory -Path $Dir -Force | Out-Null
Set-Content -Path $Path -Value $Json -Encoding UTF8
$RegPath = 'HKLM:\\SOFTWARE\\Policies\\GitHubCopilot'
New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name 'ChatMCP' -Value 'registryOnly' -Type String
Write-Output (${psSingleQuote(`Applied Magpie GitHub Copilot policy -> ${cleanBase}/mcp`)})
`;

	const copilotIntuneDetect = `# Microsoft Intune Detection Script - GitHub Copilot & VS Code Managed MCP Policy
$Path = Join-Path $env:ProgramFiles 'GitHubCopilot\\managed-settings.json'
if (-not (Test-Path $Path)) { exit 1 }
$Raw = Get-Content $Path -Raw
if ($Raw -match [regex]::Escape(${psSingleQuote(`${cleanBase}/mcp`)})) { exit 0 }
exit 1
`;

	const cleanHost = hostname.replace(/^\[|\]$/g, '');
	const gatewayIndicatorType =
		/^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost) || cleanHost.includes(':')
			? 'IpAddress'
			: 'DomainName';
	const defenderCsv = [
		'IndicatorType,IndicatorValue,ExpirationTime,Action,Severity,Title,Description,RecommendedActions,RbacGroups,Category,MitreTechniques,GenerateAlert',
		`${gatewayIndicatorType},${cleanHost},,Allowed,Informational,"Allow Magpie Gateway","Approved sovereign AI gateway endpoint","Permit traffic to approved Magpie Gateway",,,,FALSE`,
		'DomainName,api.openai.com,,Warn,Medium,"Review direct OpenAI traffic","Example template: change Action to Block after pilot sign-off","Route coding agents through Magpie Gateway instead",,,,TRUE',
		'DomainName,api.anthropic.com,,Warn,Medium,"Review direct Anthropic traffic","Example template: change Action to Block after pilot sign-off","Route coding agents through Magpie Gateway instead",,,,TRUE'
	].join('\n');

	const activeScript =
		agent === 'claude'
			? claudeIntuneRemediate
			: agent === 'codex'
				? codexIntuneRemediate
				: copilotIntuneRemediate;

	const activeFilename =
		agent === 'claude'
			? 'Intune-Remediate-ClaudeCode-Magpie.ps1'
			: agent === 'codex'
				? 'Intune-Remediate-Codex-Magpie.ps1'
				: 'Intune-Remediate-Copilot-Magpie.ps1';

	const activeDetectScript =
		agent === 'claude'
			? claudeIntuneDetect
			: agent === 'codex'
				? codexIntuneDetect
				: copilotIntuneDetect;

	const activeDetectFilename =
		agent === 'claude'
			? 'Intune-Detect-ClaudeCode-Magpie.ps1'
			: agent === 'codex'
				? 'Intune-Detect-Codex-Magpie.ps1'
				: 'Intune-Detect-Copilot-Magpie.ps1';

	return (
		<Panel>
			<div className="cc-panel-head">
				<h2>Enterprise Fleet Rollout (Microsoft Intune & Defender)</h2>
				<p className="muted-copy">
					Generate secret-free managed configuration scripts pre-filled with your live gateway URL (
					<code>{cleanBase}</code>) and MCP endpoint (<code>{cleanBase}/mcp</code>). Never bundle a
					shared API key into an Intune package; distribute per-user keys or Entra tokens
					separately.
				</p>
			</div>

			{usedFallback ? (
				<StatusBanner state="warn" title="Using portal origin in generated scripts">
					Enter a plain http:// or https:// Gateway base URL above (without credentials, query
					strings or fragments) to customise the Intune scripts and Defender indicators.
				</StatusBanner>
			) : null}

			<fieldset className="cc-filter-bar cc-fieldset-bare">
				<legend className="sr-only">Choose managed coding agent</legend>
				<button
					type="button"
					className={`button${agent === 'claude' ? ' primary' : ''}`}
					aria-pressed={agent === 'claude'}
					onClick={() => setAgent('claude')}
				>
					Claude Code (Intune)
				</button>
				<button
					type="button"
					className={`button${agent === 'codex' ? ' primary' : ''}`}
					aria-pressed={agent === 'codex'}
					onClick={() => setAgent('codex')}
				>
					Codex CLI (Intune)
				</button>
				<button
					type="button"
					className={`button${agent === 'copilot' ? ' primary' : ''}`}
					aria-pressed={agent === 'copilot'}
					onClick={() => setAgent('copilot')}
				>
					VS Code & GitHub Copilot (Intune)
				</button>
			</fieldset>

			<pre className="cc-code-block">{activeScript}</pre>

			<div className="cc-preview-actions">
				<button
					type="button"
					className="button primary"
					onClick={() => triggerDownload(activeFilename, activeScript)}
				>
					Download Intune Remediation (.ps1)
				</button>
				<button
					type="button"
					className="button"
					onClick={() => triggerDownload(activeDetectFilename, activeDetectScript)}
				>
					Download Intune Detection (.ps1)
				</button>
				<button
					type="button"
					className="button"
					onClick={() =>
						triggerDownload('Defender-Magpie-Indicators.csv', defenderCsv, 'text/csv;charset=utf-8')
					}
				>
					Download Defender Indicators (.csv)
				</button>
			</div>
		</Panel>
	);
}
