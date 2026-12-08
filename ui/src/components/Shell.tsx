import { useQueryClient } from '@tanstack/react-query';
import { Link, Outlet, useNavigate, useRouterState } from '@tanstack/react-router';
import { Breadcrumb, Button, Dropdown, Layout, Menu, type MenuProps } from 'antd';
import {
	BarChart3,
	Bolt,
	BookOpen,
	Bot,
	Boxes,
	Braces,
	Cable,
	ChevronDown,
	ChevronRight,
	Coins,
	FileCode2,
	GitFork,
	Globe,
	Home,
	KeyRound,
	LogOut,
	Menu as MenuIcon,
	MessageSquarePlus,
	Moon,
	Network,
	Play,
	Route,
	ScrollText,
	Server,
	Shield,
	ShieldCheck,
	SlidersHorizontal,
	Sun,
	UserRound
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import { apiBase } from '@/api/base';
import type { RuntimeUser } from '@/api/runtimeApi';
import logoDark from '@/assets/agw-dark.svg';
import logoLight from '@/assets/agw-light.svg';
import { StatusBanner, Tooltip, useDismissiblePopover } from '@/components/Primitives';
import { useConfigDumpMode, useRuntimeInfo } from '@/hooks';
import { enforcementLabel, isMagpie, useMagpieSession } from '@/magpie';
import { helpTopic } from '@/pages/Help';
import { useTheme } from '@/theme';

type NavItemConfig = {
	to: string;
	label: string;
	icon: React.ComponentType<{ size?: number }>;
	badge?: number;
	placeholder?: boolean;
	groupStart?: boolean;
	exact?: boolean;
};

const projectLinks = [
	{
		label: 'GitHub',
		href: 'https://github.com/agentgateway/agentgateway',
		icon: GitFork
	},
	{
		label: 'Documentation',
		href: 'https://agentgateway.dev/docs/standalone/latest/',
		icon: Globe
	},
	{
		label: 'Feedback',
		href: 'https://github.com/agentgateway/agentgateway/issues/new?title=UI%20feedback%3A%20&body=Thanks%20for%20trying%20the%20agentgateway%20UI.%0A%0AWhat%20happened%3F%0A%0AWhat%20did%20you%20expect%20instead%3F%0A%0AAny%20screenshots%2C%20logs%2C%20or%20config%20that%20would%20help%3F',
		icon: MessageSquarePlus
	}
] as const;

export function Shell() {
	const router = useRouterState();
	const navigate = useNavigate();
	const magpie = useMagpieSession();
	const canReadGateway = !isMagpie || Boolean(magpie.data?.canReadGateway);
	const runtime = useRuntimeInfo({ enabled: canReadGateway });
	const mode = useConfigDumpMode({ enabled: canReadGateway });
	const queryClient = useQueryClient();
	useEffect(() => {
		const refresh = () => {
			void queryClient.invalidateQueries({ queryKey: ['magpie-session'] });
		};
		window.addEventListener('magpie-settings-changed', refresh);
		return () => window.removeEventListener('magpie-settings-changed', refresh);
	}, [queryClient]);
	const dumpMode = mode.data?.mode === 'dump';
	const sections = runtime.data?.config;
	const { theme, toggleTheme } = useTheme();
	const nativeGroups = navigationGroups({
		hasLlm: !dumpMode && (sections?.llm ?? true),
		hasMcp: !dumpMode && (sections?.mcp ?? true),
		hasTraffic: dumpMode || (sections?.traffic ?? true),
		hasBinds: dumpMode || (sections?.binds ?? false),
		dumpMode
	});
	const magpieLinks = magpie.data?.links || [];
	const hasGovLink = (href: string) => magpieLinks.some(item => item.href === href);
	const navGroups: ReadonlyArray<NavGroup> = isMagpie
		? [
				{
					title: 'Operate',
					items: [
						...(canReadGateway ? [{ to: '/', label: 'Home', icon: Home }] : []),
						...(magpie.data?.canViewControlCentre
							? [{ to: '/control-centre', label: 'Control Centre', icon: SlidersHorizontal }]
							: []),
						...(magpie.data?.canViewApprovals
							? [
									{
										to: '/approvals',
										label: 'Approvals',
										icon: ShieldCheck,
										badge: magpie.data?.pendingCount || 0
									}
								]
							: []),
						...(hasGovLink('/audit')
							? [{ to: '/governance/audit', label: 'Decision audit', icon: ScrollText }]
							: []),
						...(magpie.data?.canViewEvidence
							? [{ to: '/evidence', label: 'Evidence pack', icon: FileCode2 }]
							: [])
					]
				},
				{
					title: 'Protection',
					items: [
						...(hasGovLink('/controls')
							? [{ to: '/governance/controls', label: 'Controls', icon: Shield }]
							: []),
						...(hasGovLink('/dlp')
							? [{ to: '/dlp-tuning', label: 'Tune DLP', icon: ShieldCheck }]
							: []),
						...(magpie.data?.canViewSinks
							? [{ to: '/siem', label: 'SIEM & Sentinel', icon: Server }]
							: []),
						...(hasGovLink('/alerts')
							? [{ to: '/governance/alerts', label: 'Alerts', icon: Bolt }]
							: [])
					]
				},
				{
					title: 'Workspace',
					items: [
						{ to: '/account', label: 'My account', icon: UserRound },
						...(magpie.data?.canUseSubscriptionPools
							? [{ to: '/llm/subscription-pools', label: 'Subscription pools', icon: Boxes }]
							: []),
						...(magpie.data?.canViewIdentity
							? [{ to: '/identity', label: 'Identity & Entra', icon: KeyRound }]
							: []),
						...(magpie.data?.canManagePeople
							? [{ to: '/people', label: 'People', icon: UserRound }]
							: []),
						...(hasGovLink('/access')
							? [{ to: '/governance/access', label: 'Roles and groups', icon: ShieldCheck }]
							: []),
						{ to: '/help', label: 'Getting started & help', icon: BookOpen }
					]
				},
				...(canReadGateway ? nativeGroups.filter(group => group.title !== 'Gateway') : []),
				{
					title: 'Governance (advanced)',
					items: magpieLinks
						.filter(
							item =>
								!['/controls', '/dlp', '/alerts', '/audit', '/approvals', '/access'].includes(
									item.href
								)
						)
						.map(item => ({
							to: `/governance${item.href}`,
							label: item.href === '/settings' ? 'Legacy settings form' : item.label,
							icon: ShieldCheck
						}))
				}
			].filter(group => group.items.length > 0)
		: nativeGroups;
	const currentUser = magpie.data || runtime.data?.user;
	const nav = navGroups.flatMap(group => group.items);
	const matchedNav = nav
		.filter(item => navItemActive(item, router.location.pathname))
		.sort((left, right) => right.to.length - left.to.length)[0];
	const currentNav = matchedNav ?? nav[0] ?? { to: '/', label: 'Home', icon: Home };
	const currentGroup = navGroups.find(group => group.items.includes(currentNav));
	const CurrentIcon = currentNav.icon;
	const selectedKeys = matchedNav && !matchedNav.placeholder ? [matchedNav.to] : [];
	// Less common pages sit under a collapsed "Advanced" section in the sidebar.
	const primaryGroups = splitNavGroups(navGroups, true);
	const advancedGroups = splitNavGroups(navGroups, false);
	const advancedActive = advancedGroups.some(group => group.items.includes(currentNav));
	const [mobileNavOpen, setMobileNavOpen] = useState(false);
	// Keyboard Enter lands on the item, not its Link; a clicked Link has already navigated.
	const onNavClick: NonNullable<MenuProps['onClick']> = ({ key, domEvent }) => {
		if (!(domEvent.target as Element).closest('a')) navigate({ to: key });
	};
	const onMobileNavClick: MenuProps['onClick'] = info => {
		setMobileNavOpen(false);
		onNavClick(info);
	};

	return (
		<Layout className={`app-shell${isMagpie ? ' magpie-shell' : ''}`} hasSider>
			<Layout.Sider className="sidebar" width={220}>
				<Link
					to={canReadGateway ? '/' : '/account'}
					className="brand"
					aria-label="agentgateway home"
				>
					<img className="brand-logo brand-logo-light" src={logoLight} alt="agentgateway" />
					<img className="brand-logo brand-logo-dark" src={logoDark} alt="agentgateway" />
					{runtime.data?.build.version && (
						<small title={runtime.data.build.gitRevision}>{runtime.data.build.version}</small>
					)}
				</Link>
				<nav className="nav-list" aria-label="Primary">
					<Menu
						mode="inline"
						inlineIndent={9}
						items={navMenuItems(primaryGroups)}
						selectedKeys={selectedKeys}
						onClick={onNavClick}
					/>
					{advancedGroups.length > 0 && (
						<details
							className="advanced-navigation"
							key={router.location.pathname}
							open={advancedActive}
						>
							<summary>
								<SlidersHorizontal size={16} /> Advanced <ChevronDown size={14} />
							</summary>
							<Menu
								mode="inline"
								inlineIndent={9}
								items={navMenuItems(advancedGroups)}
								selectedKeys={selectedKeys}
								onClick={onNavClick}
							/>
						</details>
					)}
				</nav>
				<div className="sidebar-links">
					{projectLinks.map(link => {
						const Icon = link.icon;
						return (
							<Tooltip content={link.label} key={link.href} side="top">
								<Button
									type="text"
									href={link.href}
									target="_blank"
									rel="noreferrer"
									aria-label={link.label}
									icon={<Icon size={17} />}
								/>
							</Tooltip>
						);
					})}
				</div>
			</Layout.Sider>
			<Layout className="main-area">
				<Layout.Header className="topbar">
					<div className="topbar-left">
						<div className="mobile-nav">
							<Dropdown
								transitionName=""
								trigger={['click']}
								open={mobileNavOpen}
								onOpenChange={setMobileNavOpen}
								menu={{
									items: navMenuItems(primaryGroups),
									selectedKeys,
									onClick: onMobileNavClick
								}}
								classNames={{ root: 'mobile-nav-menu' }}
								popupRender={menu => (
									<div className="mobile-nav-panel">
										{menu}
										{advancedGroups.length > 0 && (
											<details
												className="advanced-navigation"
												key={router.location.pathname}
												open={advancedActive}
											>
												<summary>
													<SlidersHorizontal size={16} /> Advanced <ChevronDown size={14} />
												</summary>
												<Menu
													mode="inline"
													inlineIndent={9}
													items={navMenuItems(advancedGroups)}
													selectedKeys={selectedKeys}
													onClick={onMobileNavClick}
												/>
											</details>
										)}
									</div>
								)}
							>
								<Button className="mobile-nav-trigger" icon={<MenuIcon size={17} />}>
									<CurrentIcon size={16} />
									<span>{currentNav.label}</span>
								</Button>
							</Dropdown>
						</div>
						{matchedNav && currentGroup && (
							<Breadcrumb
								className="breadcrumb"
								aria-label="Breadcrumb"
								separator={<ChevronRight size={14} />}
								items={[{ title: currentGroup.title }, { title: matchedNav.label }]}
							/>
						)}
					</div>
					<div className="topbar-controls">
						{isMagpie && (
							<Link
								to="/help/$topic"
								params={{ topic: helpTopic(router.location.pathname) }}
								aria-label="Help"
								title="Help for this page"
								className="icon-button"
							>
								<BookOpen size={18} aria-hidden="true" />
							</Link>
						)}
						{isMagpie &&
							magpie.data &&
							(magpie.data.canViewControlCentre ? (
								<Link
									className="magpie-mode"
									to="/control-centre"
									title="Open Control Centre to manage posture presets, cohort enforcement, and kill switches."
								>
									{enforcementLabel(magpie.data)}
								</Link>
							) : (
								<span
									className="magpie-mode"
									title="The organisation default. An administrator can enforce one group without changing everyone else."
								>
									{enforcementLabel(magpie.data)}
								</span>
							))}
						{currentUser && (
							<UserMenu user={currentUser} canManagePeople={magpie.data?.canManagePeople} />
						)}
						<Tooltip content="Toggle theme">
							<Button
								aria-label="Toggle theme"
								onClick={toggleTheme}
								icon={theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
							/>
						</Tooltip>
					</div>
				</Layout.Header>
				<Layout.Content className="content">
					{isMagpie && (magpie.data?.killGlobal || (magpie.data?.killAgents?.length ?? 0) > 0) && (
						<StatusBanner
							state="bad"
							title={
								magpie.data?.killGlobal
									? 'Global kill switch is active'
									: `Per-agent kill switch active (${magpie.data?.killAgents?.length})`
							}
							action={
								magpie.data?.canViewControlCentre ? (
									<Link className="button" to="/control-centre">
										Manage in Control Centre
									</Link>
								) : undefined
							}
						>
							{magpie.data?.killGlobal
								? 'All enforced AI traffic is blocked immediately. Cohorts explicitly set to Trial remain log-only.'
								: `Blocked agent IDs: ${magpie.data?.killAgents?.join(', ')}.`}
						</StatusBanner>
					)}
					{runtime.data?.configReload && !runtime.data.configReload.synchronized && (
						<StatusBanner state="warn" title="Configuration reload failed">
							The last configuration reload was rejected, so the gateway is still running the
							previous configuration. Fix the configuration and save it to retry.
						</StatusBanner>
					)}
					{runtime.data?.ui.configStoreMode === 'readOnly' &&
						!router.location.pathname.includes('/governance/') &&
						!['/account', '/people'].includes(router.location.pathname) && (
							<StatusBanner state="info" title="Read-only mode">
								The UI is configured as read-only. Editing is disabled.
							</StatusBanner>
						)}
					<Outlet />
				</Layout.Content>
			</Layout>
		</Layout>
	);
}

function UserMenu({ user, canManagePeople }: { user: RuntimeUser; canManagePeople?: boolean }) {
	const [open, setOpen] = useState(false);
	const trigger = useRef<HTMLButtonElement>(null);
	const ref = useDismissiblePopover<HTMLDivElement>(open, () => {
		setOpen(false);
		trigger.current?.focus();
	});
	const label = user.name || user.email || user.subject || 'Signed in';
	const initials = user.name
		? user.name
				.split(/\s+/)
				.slice(0, 2)
				.map(part => Array.from(part)[0])
				.join('')
				.toLocaleUpperCase()
		: Array.from(user.email || user.subject || '')
				.slice(0, 1)
				.join('')
				.toLocaleUpperCase();

	return (
		<div className="user-menu" ref={ref}>
			<Button
				ref={trigger}
				type="text"
				className="user-menu-trigger"
				aria-label={`Account: ${label}`}
				aria-expanded={open}
				aria-controls="user-menu-panel"
				onClick={() => setOpen(!open)}
			>
				<span className="user-avatar" aria-hidden="true">
					{initials || <UserRound size={16} />}
				</span>
				<span className="user-menu-name">{label}</span>
				<ChevronDown size={14} aria-hidden="true" />
			</Button>
			{open && (
				<section id="user-menu-panel" className="user-menu-panel" aria-label="Your account">
					<div className="user-menu-identity">
						<span className="user-menu-caption">Signed in as</span>
						<strong>{label}</strong>
						{user.email && user.email !== label && <span>{user.email}</span>}
					</div>
					{isMagpie && (
						<Link className="user-menu-signout" to="/account" onClick={() => setOpen(false)}>
							My account · Change password
						</Link>
					)}
					{isMagpie && canManagePeople && (
						<Link className="user-menu-signout" to="/people" onClick={() => setOpen(false)}>
							Invite colleague
						</Link>
					)}
					{user.canLogout && (
						<form action={`${apiBase}/api/auth/logout`} method="post">
							<Button type="text" block htmlType="submit" icon={<LogOut size={16} />}>
								Sign out
							</Button>
						</form>
					)}
				</section>
			)}
		</div>
	);
}

type NavGroup = { title: string; items: readonly NavItemConfig[] };

const essentialPaths = new Set([
	'/',
	'/control-centre',
	'/approvals',
	'/evidence',
	'/siem',
	'/identity',
	'/account',
	'/llm/subscription-pools',
	'/help',
	'/dlp-tuning',
	'/people',
	'/governance/access',
	'/llm/get-started',
	'/llm/models',
	'/llm/keys',
	'/llm/playground',
	'/llm/client-setup',
	'/governance/audit',
	'/governance/alerts',
	'/governance/controls'
]);

function splitNavGroups(groups: ReadonlyArray<NavGroup>, essential: boolean): NavGroup[] {
	return groups
		.map(group => ({
			...group,
			items: group.items.filter(item => essentialPaths.has(item.to) === essential)
		}))
		.filter(group => group.items.length);
}

function navMenuItems(groups: ReadonlyArray<NavGroup>): MenuProps['items'] {
	return groups.map(group => ({
		type: 'group',
		key: group.title,
		label: group.title,
		children: group.items.map(item => {
			const Icon = item.icon;
			return {
				key: item.to,
				icon: <Icon size={17} />,
				label: (
					<Link to={item.to}>
						{item.label}
						{item.badge && item.badge > 0 ? <span className="nav-badge">{item.badge}</span> : null}
					</Link>
				),
				className: item.groupStart ? 'nav-group-start' : undefined
			};
		})
	}));
}

function navigationGroups(options: {
	hasBinds: boolean;
	hasLlm: boolean;
	hasMcp: boolean;
	hasTraffic: boolean;
	dumpMode: boolean;
}): ReadonlyArray<{ title: string; items: readonly NavItemConfig[] }> {
	const groups: Array<{ title: string; items: readonly NavItemConfig[] }> = [
		{
			title: 'Gateway',
			items: [{ to: '/', label: 'Home', icon: Home }]
		}
	];
	if (!options.dumpMode) {
		groups.push({
			title: 'LLM',
			items: options.hasLlm
				? [
						{ to: '/llm/models', label: 'Models', icon: Bot },
						{ to: '/llm/providers', label: 'Providers', icon: Boxes },

						{
							to: '/llm/policies',
							label: 'Policies',
							icon: Bolt,
							groupStart: true
						},
						{ to: '/llm/guardrails', label: 'Guardrails', icon: Shield },
						{ to: '/llm/keys', label: 'Virtual API Keys', icon: KeyRound },
						{ to: '/llm/costs', label: 'Costs', icon: Coins },

						{
							to: '/llm/analytics',
							label: 'Analytics',
							icon: BarChart3,
							groupStart: true
						},
						{ to: '/llm/logs', label: 'Logs', icon: ScrollText },

						{
							to: '/llm/client-setup',
							label: 'Client Setup',
							icon: Cable,
							groupStart: true
						},
						{ to: '/llm/playground', label: 'Chat Playground', icon: Play }
					]
				: [
						{
							to: '/llm/get-started',
							label: 'Get started',
							icon: Bot,
							placeholder: true
						}
					]
		});
		groups.push({
			title: 'MCP',
			items: options.hasMcp
				? [
						{ to: '/mcp/servers', label: 'Servers', icon: Server },
						{ to: '/mcp/policies', label: 'Policies', icon: ShieldCheck },
						{ to: '/mcp/playground', label: 'Tool Playground', icon: Play }
					]
				: [
						{
							to: '/mcp/get-started',
							label: 'Get started',
							icon: Server,
							placeholder: true
						}
					]
		});
	} else {
		groups.push({
			title: 'LLM',
			items: [
				{ to: '/llm/models', label: 'Models', icon: Bot },
				{ to: '/llm/client-setup', label: 'Client Setup', icon: Cable }
			]
		});
	}
	groups.push({
		title: 'Traffic',
		items: options.dumpMode
			? [
					{ to: '/traffic/listeners', label: 'Listeners', icon: Network },
					{ to: '/traffic/routes', label: 'Routes', icon: Route },
					{ to: '/traffic/policies', label: 'Policies', icon: ShieldCheck }
				]
			: options.hasTraffic
				? [
						{ to: '/traffic/gateways', label: 'Gateways', icon: Network },
						...(options.hasBinds
							? [
									{
										to: '/traffic/listeners',
										label: 'Listeners',
										icon: Network
									}
								]
							: []),
						{ to: '/traffic/routes', label: 'Routes', icon: Route }
					]
				: [
						{
							to: '/traffic/get-started',
							label: 'Get started',
							icon: Network,
							placeholder: true
						}
					]
	});
	groups.push({
		title: 'Tools',
		items: options.dumpMode
			? [{ to: '/cel', label: 'CEL Playground', icon: Braces }]
			: [
					{ to: '/cel', label: 'CEL Playground', icon: Braces },
					{
						to: '/raw-config',
						label: 'Raw Configuration',
						icon: FileCode2,
						exact: true
					},
					{
						to: '/settings',
						label: 'Settings',
						icon: SlidersHorizontal
					}
				]
	});
	return groups;
}

function navItemActive(item: { to: string; exact?: boolean }, path: string) {
	if (item.to === '/') return path === '/';
	if (item.exact) return path === item.to;
	return path === item.to || path.startsWith(`${item.to}/`);
}
