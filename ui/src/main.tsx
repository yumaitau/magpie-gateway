import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
	createRootRoute,
	createRoute,
	createRouter,
	RouterProvider,
	redirect
} from '@tanstack/react-router';
import React from 'react';
import { createRoot } from 'react-dom/client';

import { routerBasePath } from '@/basePath';
import { Shell } from '@/components/Shell';
import { isMagpie } from '@/magpie';
import { ApprovalsInboxPage } from '@/pages/ApprovalsInbox';
import { CelPage } from '@/pages/Cel';
import { ClientSetupPage } from '@/pages/ClientSetup';
import { ControlCentrePage } from '@/pages/ControlCentre';
import { CostsPage } from '@/pages/Costs';
import { DlpTuningPage } from '@/pages/DlpTuning';
import { DumpPoliciesPage } from '@/pages/DumpPolicies';
import { EvidencePackPage } from '@/pages/EvidencePack';
import { LlmGetStartedPage, McpGetStartedPage, TrafficGetStartedPage } from '@/pages/GetStarted';
import { GuardrailsPage } from '@/pages/Guardrails';
import { HelpPage } from '@/pages/Help';
import { HomePage } from '@/pages/Home';
import { IdentityEntraPage } from '@/pages/IdentityEntra';
import { KeysPage } from '@/pages/Keys';
import { LoginPage } from '@/pages/Login';
import { AnalyticsPage, LogsPage } from '@/pages/Logs';
import {
	MagpieAcceptPage,
	MagpieAccountPage,
	MagpieLoginPage,
	MagpiePeoplePage
} from '@/pages/MagpieAccounts';
import { MagpieGovernancePage } from '@/pages/MagpieGovernance';
import { McpPlaygroundPage } from '@/pages/McpPlayground';
import { McpServersPage } from '@/pages/McpServers';
import { ModelsPage } from '@/pages/Models';
import { PlaygroundPage } from '@/pages/Playground';
import { McpPoliciesPage, PoliciesPage } from '@/pages/Policies';
import { ProvidersPage } from '@/pages/Providers';
import { SiemSinksPage } from '@/pages/SiemSinks';
import { SubscriptionPoolsPage } from '@/pages/SubscriptionPools';
import { ObservabilitySettingsPage } from '@/pages/settings/ObservabilitySettings';
import { SettingsLayout, settingsTabs } from '@/pages/settings/Settings';
import { UiSettingsPage } from '@/pages/settings/UiSettings';
import { TrafficGatewaysPage } from '@/pages/TrafficGateways';
import { TrafficListenersPage } from '@/pages/TrafficListeners';
import { TrafficRoutesPage } from '@/pages/TrafficRoutes';
import { ThemeProvider } from '@/theme';
import '@fontsource/geist-sans/latin-400.css';
import '@fontsource/geist-sans/latin-500.css';
import '@fontsource/geist-sans/latin-600.css';
import '@fontsource/geist-sans/latin-700.css';
import '@/styles.css';
import '@/styles/magpie.css';
import '@/styles/analytics.css';
import '@/styles/onboarding.css';

const LazyRawConfigPage = React.lazy(() =>
	import('@/pages/RawConfig').then(module => ({
		default: module.RawConfigPage
	}))
);

const rootRoute = createRootRoute();

// Keep login outside Shell so it does not fetch protected application data.
const loginRoute = createRoute({
	getParentRoute: () => rootRoute,
	path: '/login',
	beforeLoad: async () => {
		if (!isMagpie) return;
		const session = await fetch('/api/magpie/session', {
			credentials: 'same-origin',
			cache: 'no-store'
		}).catch(() => null);
		if (session?.ok) throw redirect({ href: '/', reloadDocument: true, replace: true });
	},
	component: isMagpie ? MagpieLoginPage : LoginPage
});

const appRoute = createRoute({
	getParentRoute: () => rootRoute,
	id: 'app',
	component: Shell
});

const helpRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/help',
	component: HelpPage
});
const helpTopicRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/help/$topic',
	component: HelpPage
});
const dlpTuningRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/dlp-tuning',
	component: DlpTuningPage
});
const controlCentreRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/control-centre',
	component: ControlCentrePage
});
const approvalsInboxRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/approvals',
	component: ApprovalsInboxPage
});
const identityEntraRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/identity',
	component: IdentityEntraPage
});
const siemSinksRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/siem',
	component: SiemSinksPage
});
const evidencePackRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/evidence',
	component: EvidencePackPage
});

const magpieAccountRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/account',
	component: MagpieAccountPage
});
const magpiePeopleRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/people',
	component: MagpiePeoplePage
});
const magpieGovernanceRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/governance/$page',
	component: MagpieGovernancePage
});
const magpieAcceptRoute = createRoute({
	getParentRoute: () => rootRoute,
	path: '/accept-invitation',
	component: MagpieAcceptPage
});
const magpieResetRoute = createRoute({
	getParentRoute: () => rootRoute,
	path: '/reset-password',
	component: MagpieAcceptPage
});

const indexRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/',
	component: HomePage
});

const dumpPoliciesRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/traffic/policies',
	component: DumpPoliciesPage
});

const modelsRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/models',
	component: ModelsPage
});

const llmGetStartedRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/get-started',
	component: LlmGetStartedPage
});

const providersRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/providers',
	component: ProvidersPage
});
const subscriptionPoolsRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/subscription-pools',
	component: SubscriptionPoolsPage
});

const logsRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/logs',
	component: LogsPage
});

const analyticsRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/analytics',
	component: AnalyticsPage
});

const policiesRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/policies',
	component: PoliciesPage
});

const guardrailsRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/guardrails',
	component: GuardrailsPage
});

const costsRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/costs',
	component: CostsPage
});

const keysRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/keys',
	component: KeysPage
});

const playgroundRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/playground',
	component: PlaygroundPage
});

const clientSetupRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/llm/client-setup',
	component: ClientSetupPage
});

const mcpServersRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/mcp/servers',
	component: McpServersPage
});

const mcpPoliciesRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/mcp/policies',
	component: McpPoliciesPage
});

const mcpGetStartedRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/mcp/get-started',
	component: McpGetStartedPage
});

const mcpPlaygroundRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/mcp/playground',
	component: McpPlaygroundPage
});

const trafficListenersRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/traffic/listeners',
	component: TrafficListenersPage
});

const trafficGatewaysRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/traffic/gateways',
	component: TrafficGatewaysPage
});

const trafficGetStartedRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/traffic/get-started',
	component: TrafficGetStartedPage
});

const trafficRoutesRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/traffic/routes',
	component: TrafficRoutesPage
});

const celRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/cel',
	component: CelPage
});

const rawConfigRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/raw-config',
	component: RawConfigRoute
});

const settingsRoute = createRoute({
	getParentRoute: () => appRoute,
	path: '/settings',
	component: SettingsLayout
});

const settingsIndexRoute = createRoute({
	getParentRoute: () => settingsRoute,
	path: '/',
	beforeLoad: () => {
		throw redirect({ to: settingsTabs[0].to, replace: true });
	}
});

const uiSettingsRoute = createRoute({
	getParentRoute: () => settingsRoute,
	path: '/ui',
	component: UiSettingsPage
});

const observabilitySettingsRoute = createRoute({
	getParentRoute: () => settingsRoute,
	path: '/observability',
	component: ObservabilitySettingsPage
});

function RawConfigRoute() {
	return (
		<React.Suspense
			fallback={
				<div className="page-stack">
					<p className="muted-copy">Loading raw configuration...</p>
				</div>
			}
		>
			<LazyRawConfigPage />
		</React.Suspense>
	);
}

const router = createRouter({
	basepath: routerBasePath(),
	routeTree: rootRoute.addChildren([
		loginRoute,
		magpieAcceptRoute,
		magpieResetRoute,
		appRoute.addChildren([
			indexRoute,
			magpieAccountRoute,
			helpRoute,
			helpTopicRoute,
			controlCentreRoute,
			approvalsInboxRoute,
			identityEntraRoute,
			siemSinksRoute,
			evidencePackRoute,
			dlpTuningRoute,
			magpiePeopleRoute,
			magpieGovernanceRoute,
			dumpPoliciesRoute,
			llmGetStartedRoute,
			modelsRoute,
			providersRoute,
			subscriptionPoolsRoute,
			policiesRoute,
			guardrailsRoute,
			costsRoute,
			logsRoute,
			analyticsRoute,
			keysRoute,
			playgroundRoute,
			clientSetupRoute,
			mcpGetStartedRoute,
			mcpServersRoute,
			mcpPoliciesRoute,
			mcpPlaygroundRoute,
			trafficGetStartedRoute,
			trafficGatewaysRoute,
			trafficListenersRoute,
			trafficRoutesRoute,
			celRoute,
			settingsRoute.addChildren([settingsIndexRoute, uiSettingsRoute, observabilitySettingsRoute]),
			rawConfigRoute
		])
	])
});

declare module '@tanstack/react-router' {
	interface Register {
		router: typeof router;
	}
}

const queryClient = new QueryClient({
	defaultOptions: {
		queries: {
			staleTime: 5_000,
			refetchOnWindowFocus: false
		}
	}
});

const rootElement = document.getElementById('root');
if (!rootElement) throw new Error('Missing root element');
createRoot(rootElement).render(
	<React.StrictMode>
		<QueryClientProvider client={queryClient}>
			<ThemeProvider>
				<RouterProvider router={router} />
			</ThemeProvider>
		</QueryClientProvider>
	</React.StrictMode>
);
