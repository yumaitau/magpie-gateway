import { useQuery } from '@tanstack/react-query';
export const isMagpie = import.meta.env.VITE_MAGPIE === 'true';
export type MagpieSession = {
	name: string;
	email: string;
	subject: string;
	canLogout: boolean;
	canReadGateway: boolean;
	canManagePeople: boolean;
	canUseSubscriptionPools?: boolean;
	canViewControlCentre?: boolean;
	canViewApprovals?: boolean;
	canViewIdentity?: boolean;
	canViewEvidence?: boolean;
	canViewSinks?: boolean;
	canChangeEnforcement: boolean;
	mode: string;
	sovereignMode?: boolean;
	killGlobal?: boolean;
	killAgents?: string[];
	pendingCount?: number;
	enforcingGroups?: string[];
	trialGroups?: string[];
	links: { href: string; label: string }[];
};
export function enforcementLabel(
	session: Pick<MagpieSession, 'mode' | 'enforcingGroups' | 'trialGroups'>
) {
	const enforcing = session.enforcingGroups?.length ?? 0;
	const trial = session.trialGroups?.length ?? 0;
	if (session.mode === 'log-only') {
		return enforcing === 0 ? 'Trial' : `Trial · ${enforcing} enforcing`;
	}
	return trial === 0 ? 'Enforcing' : `Enforcing · ${trial} on trial`;
}
export async function magpieApi<T>(path: string, body?: unknown): Promise<T> {
	const response = await fetch(path, {
		credentials: 'same-origin',
		...(body === undefined
			? {}
			: {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify(body)
				})
	});
	const text = await response.text();
	let parsed: unknown;
	try {
		parsed = text ? JSON.parse(text) : undefined;
	} catch {
		parsed = undefined;
	}
	if (!response.ok) {
		const message =
			parsed && typeof parsed === 'object' && 'error' in parsed && typeof parsed.error === 'string'
				? parsed.error
				: text.trim() || response.statusText || 'The request could not be completed.';
		throw new Error(message);
	}
	return parsed as T;
}
export function useMagpieSession() {
	return useQuery<MagpieSession>({
		queryKey: ['magpie-session'],
		enabled: isMagpie,
		queryFn: async () => {
			const r = await fetch('/api/magpie/session', { credentials: 'same-origin' });
			if (r.status === 401) {
				location.assign('/ui/login');
				throw new Error('Sign in required');
			}
			if (!r.ok) throw new Error('Session unavailable');
			return r.json();
		},
		retry: false,
		refetchInterval: 30000
	});
}
