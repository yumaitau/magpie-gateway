import { providerLabel, providerReferenceName } from '@/config';
import type { LlmModel, LlmProvider, ModelProvider } from '@/types';

export function resolveModelName(
	model: LlmModel | undefined,
	explicitModel?: string,
	providers: LlmProvider[] = []
) {
	void providers;
	if (!model) return explicitModel?.trim() || '';
	if (!isWildcardModelName(model.name)) return model.name;
	const trimmed = explicitModel?.trim() ?? '';
	return wildcardMatchesModel(model.name, trimmed) ? trimmed : model.name;
}

export function modelProviderLabel(model: LlmModel, providers: LlmProvider[] = []) {
	return resolvedProviderLabel(model.provider, providers);
}

export function resolvedProviderLabel(
	provider: ModelProvider,
	providers: LlmProvider[] = [],
	seen = new Set<string>()
): string {
	const reference = providerReferenceName(provider);
	if (!reference) return providerLabel(provider);
	if (seen.has(reference)) return 'custom';
	const shared = providers.find(item => item.name === reference);
	if (!shared) return 'custom';
	seen.add(reference);
	return resolvedProviderLabel(shared.provider, providers, seen);
}

/** The model catalog provider key the gateway uses for a model, mirroring its provider resolution. */
export function catalogProviderName(provider: ModelProvider, providers: LlmProvider[] = []) {
	const reference = providerReferenceName(provider);
	const shared = reference ? providers.find(item => item.name === reference) : undefined;
	const resolved = shared?.provider ?? provider;
	if (typeof resolved === 'object' && 'custom' in resolved) {
		return resolved.custom.providerOverride ?? shared?.name ?? 'custom';
	}
	return resolvedProviderLabel(provider, providers);
}

export function isWildcardModelName(name: string) {
	return name.includes('*');
}

export function wildcardModelPrefix(name: string) {
	const wildcardIndex = name.indexOf('*');
	return wildcardIndex >= 0 ? name.slice(0, wildcardIndex) : name;
}

/**
 * The prefix that turns a catalog model ID into a name clients request from a wildcard model, or
 * undefined when catalog IDs do not map to requestable names (a fixed or custom upstream model).
 */
export function wildcardCatalogPrefix(model: LlmModel): string | undefined {
	if (model.params?.model) return undefined;
	const expression = model.transformation?.model;
	if (!expression) return '';
	const prefix = wildcardModelPrefix(model.name);
	return expression === `llmRequest.model.stripPrefix("${prefix}")` ? prefix : undefined;
}

export function wildcardResolvedSuffix(targetModel: string, wildcardName: string, prefix: string) {
	if (targetModel === wildcardName || targetModel === prefix) return '';
	if (!prefix) return targetModel === '*' ? '' : targetModel;
	return targetModel.startsWith(prefix) ? targetModel.slice(prefix.length) : targetModel;
}

export function selectedConfiguredModelName(concreteModel: string, models: LlmModel[]) {
	const exact = models.find(model => model.name === concreteModel);
	if (exact) return exact.name;
	const wildcard = models
		.map((model, index) => ({ model, index }))
		.filter(
			({ model }) =>
				isWildcardModelName(model.name) &&
				(concreteModel === wildcardModelPrefix(model.name) ||
					wildcardMatchesModel(model.name, concreteModel))
		)
		.sort((left, right) => {
			const specificity =
				wildcardSpecificity(right.model.name) - wildcardSpecificity(left.model.name);
			return specificity || left.index - right.index;
		})[0]?.model;
	return wildcard?.name ?? models[0]?.name ?? '';
}

export function concreteModelName(configuredModelName: string, specificModel: string) {
	if (!isWildcardModelName(configuredModelName)) return configuredModelName;
	return `${wildcardModelPrefix(configuredModelName)}${specificModel}`;
}

export function wildcardMatchesModel(pattern: string, model: string) {
	if (pattern === '*') return Boolean(model.trim());
	const wildcardIndex = pattern.indexOf('*');
	if (wildcardIndex < 0) return pattern === model;
	const prefix = pattern.slice(0, wildcardIndex);
	const suffix = pattern.slice(wildcardIndex + 1);
	return (
		model.startsWith(prefix) &&
		model.endsWith(suffix) &&
		model.length > prefix.length + suffix.length
	);
}

function wildcardSpecificity(pattern: string) {
	const wildcardIndex = pattern.indexOf('*');
	if (wildcardIndex < 0) return Number.MAX_SAFE_INTEGER;
	return pattern.length - 1;
}

// Catalog identity can differ from the wire protocol (for example xAI uses OpenAI).
export function modelCatalogProvider(
	model: Pick<LlmModel, 'provider' | 'params'>,
	providers: LlmProvider[] = [],
	seen = new Set<string>()
): string {
	const baseUrl = model.params?.baseUrl;
	if (baseUrl) {
		try {
			const url = new URL(baseUrl);
			const known: Record<string, string> = {
				'api.x.ai': 'xai',
				'api.openai.com': 'openai',
				'api.anthropic.com': 'anthropic',
				'openrouter.ai': 'openrouter'
			};
			if (url.hostname === 'opencode.ai') {
				return url.pathname === '/zen/go' || url.pathname.startsWith('/zen/go/')
					? 'opencode-go'
					: 'opencode';
			}
			// Unknown compatible endpoints should let the user choose a catalog source.
			return known[url.hostname] ?? 'custom';
		} catch {
			return 'custom';
		}
	}
	const custom = model.provider;
	if (
		typeof custom === 'object' &&
		custom &&
		'custom' in custom &&
		custom.custom.providerOverride
	) {
		return custom.custom.providerOverride;
	}
	const reference = providerReferenceName(model.provider);
	if (!reference) {
		const provider = providerLabel(model.provider);
		const aliases: Record<string, string> = {
			bedrock: 'aws.bedrock',
			gemini: 'gcp.gemini',
			vertex: 'gcp.vertex_ai',
			openai_legacy: 'openai'
		};
		return aliases[provider] ?? provider;
	}
	if (seen.has(reference)) return 'custom';
	seen.add(reference);
	const shared = providers.find(item => item.name === reference);
	return shared ? modelCatalogProvider(shared, providers, seen) : 'custom';
}
