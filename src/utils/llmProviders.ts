import type { ParsedInlineImage } from './osintGraph';
import {
  ApiAuthError,
  getActiveCustomProvider,
  getGlobalApiKey,
  MISSING_API_KEY_CODE,
  MISSING_API_KEY_MESSAGE,
  normalizeBaseUrl,
  readGlobalSettings,
  type AvailableModelOption,
  type CustomProviderType,
} from './globalSettings';
import { showToast } from './toast';

export type LlmProviderId =
  | 'anthropic'
  | 'openai'
  | 'openrouter'
  | 'abliteration'
  | 'google'
  | 'deepseek'
  | 'mistral'
  | 'local'
  | 'modal';

export const DEFAULT_LOCAL_LLM_BASE_URL = 'http://localhost:11434/v1';
export const MODAL_BASE_URL_PLACEHOLDER =
  'https://<your-username>--vllm-server.modal.run/v1';
export const MODAL_DEPLOY_GUIDE_URL =
  'https://modal.com/docs/guide/ex/vllm_inference';
export const MODAL_REQUEST_TIMEOUT_MS = 60_000;
export const LOCAL_AI_DISCLAIMER =
  'Requires Ollama or LM Studio running on your machine. Best for PCs with dedicated GPUs.';
export const UNCENSORED_PROVIDER_HELPER_TEXT =
  'Uncensored providers like OpenRouter and Abliteration API are recommended for OSINT analysis without refusal filters.';
export const LOCAL_AI_CONNECTION_ERROR_CODE = 'LOCAL_AI_UNREACHABLE';
export const LOCAL_AI_CONNECTION_ERROR_MESSAGE =
  'Local AI not detected. Make sure Ollama is running and allow CORS.';

export class LocalAiConnectionError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(
    message = LOCAL_AI_CONNECTION_ERROR_MESSAGE,
    status = 503,
    code = LOCAL_AI_CONNECTION_ERROR_CODE,
  ) {
    super(message);
    this.name = 'LocalAiConnectionError';
    this.status = status;
    this.code = code;
  }
}

export function isLocalAiConnectionError(
  error: unknown,
): error is LocalAiConnectionError {
  return (
    error instanceof LocalAiConnectionError ||
    (error instanceof Error &&
      'code' in error &&
      (error as { code?: unknown }).code === LOCAL_AI_CONNECTION_ERROR_CODE)
  );
}

export interface LlmProviderMeta {
  id: LlmProviderId;
  name: string;
  envVarName: string;
  endpointLabel: string;
  endpointUrl: string | null;
  consoleUrl: string;
  defaultModel: string;
  models: readonly string[];
  keyPlaceholder: string;
  supportsVision: boolean;
  description: string;
}

export const LLM_PROVIDERS: readonly LlmProviderMeta[] = [
  {
    id: 'anthropic',
    name: 'Anthropic',
    envVarName: 'ANTHROPIC_API_KEY',
    endpointLabel: '/api/llm/generate (api.anthropic.com)',
    endpointUrl: 'https://api.anthropic.com/v1/messages',
    consoleUrl: 'https://console.anthropic.com/settings/keys',
    defaultModel: 'claude-3-5-sonnet-latest',
    models: [
      'claude-3-5-sonnet-latest',
      'claude-3-7-sonnet-latest',
      'claude-3-5-haiku-latest',
      'claude-3-opus-latest',
    ],
    keyPlaceholder: 'ANTHROPIC_API_KEY (Server Secret)',
    supportsVision: true,
    description: 'Server-proxied Anthropic Messages API with multimodal vision inspection.',
  },
  {
    id: 'openai',
    name: 'OpenAI',
    envVarName: 'OPENAI_API_KEY',
    endpointLabel: '/api/llm/generate (api.openai.com)',
    endpointUrl: 'https://api.openai.com/v1/chat/completions',
    consoleUrl: 'https://platform.openai.com/api-keys',
    defaultModel: 'gpt-4o',
    models: ['gpt-4o', 'gpt-4o-mini', 'gpt-4.1', 'o4-mini'],
    keyPlaceholder: 'OPENAI_API_KEY (Server Secret)',
    supportsVision: true,
    description: 'Server-proxied OpenAI Chat Completions API with multimodal image understanding.',
  },
  {
    id: 'openrouter',
    name: 'OpenRouter',
    envVarName: 'OPENROUTER_API_KEY',
    endpointLabel: '/api/llm/generate (openrouter.ai)',
    endpointUrl: 'https://openrouter.ai/api/v1/chat/completions',
    consoleUrl: 'https://openrouter.ai/keys',
    defaultModel: 'cognitivecomputations/dolphin-mistral-24b-venice-edition',
    models: [
      'cognitivecomputations/dolphin-mistral-24b-venice-edition',
      'sao10k/l3-lunaris-8b',
      'nousresearch/hermes-4-405b',
      'anthropic/claude-3.5-sonnet',
      'openai/gpt-4o',
      'google/gemini-2.0-flash-001',
      'deepseek/deepseek-chat',
    ],
    keyPlaceholder: 'OPENROUTER_API_KEY (Server Secret)',
    supportsVision: true,
    description:
      'Server-proxied OpenAI-compatible multi-model router with uncensored models (Dolphin, Lunaris, Hermes) and standard cloud models.',
  },
  {
    id: 'abliteration',
    name: 'Abliteration API',
    envVarName: 'ABLITERATION_API_KEY',
    endpointLabel: '/api/llm/generate (api.abliteration.ai)',
    endpointUrl: 'https://api.abliteration.ai/v1/chat/completions',
    consoleUrl: 'https://abliteration.ai',
    defaultModel: 'abliterated-model-large-v2',
    models: ['abliterated-model-large-v2', 'abliterated-model'],
    keyPlaceholder: 'ABLITERATION_API_KEY',
    supportsVision: true,
    description:
      'OpenAI-compatible abliterated model API for unfiltered OSINT text and vision analysis.',
  },
  {
    id: 'google',
    name: 'Google',
    envVarName: 'GEMINI_API_KEY',
    endpointLabel: '/api/llm/generate (Gemini REST)',
    endpointUrl: '/api/gemini/generate',
    consoleUrl: 'https://aistudio.google.com/apikey',
    defaultModel: 'gemini-1.5-flash',
    models: [
      'gemini-1.5-flash',
      'gemini-1.5-pro',
      'gemini-2.0-flash',
      'gemini-2.0-pro',
    ],
    keyPlaceholder: 'GEMINI_API_KEY (Server Secret)',
    supportsVision: true,
    description: 'Server-side Google Gemini REST API for multimodal OSINT inspection.',
  },
  {
    id: 'deepseek',
    name: 'DeepSeek',
    envVarName: 'DEEPSEEK_API_KEY',
    endpointLabel: '/api/llm/generate (api.deepseek.com)',
    endpointUrl: 'https://api.deepseek.com/chat/completions',
    consoleUrl: 'https://platform.deepseek.com/api_keys',
    defaultModel: 'deepseek-chat',
    models: ['deepseek-chat', 'deepseek-reasoner'],
    keyPlaceholder: 'DEEPSEEK_API_KEY (Server Secret)',
    supportsVision: false,
    description:
      'Server-proxied DeepSeek reasoning API (processes text prompts, OCR, and EXIF context).',
  },
  {
    id: 'mistral',
    name: 'Mistral',
    envVarName: 'MISTRAL_API_KEY',
    endpointLabel: '/api/llm/generate (api.mistral.ai)',
    endpointUrl: 'https://api.mistral.ai/v1/chat/completions',
    consoleUrl: 'https://console.mistral.ai/api-keys',
    defaultModel: 'pixtral-large-latest',
    models: [
      'pixtral-large-latest',
      'pixtral-12b-2409',
      'mistral-large-latest',
      'mistral-small-latest',
    ],
    keyPlaceholder: 'MISTRAL_API_KEY (Server Secret)',
    supportsVision: true,
    description: 'Server-proxied Mistral API with Pixtral multimodal vision models.',
  },
  {
    id: 'local',
    name: 'Local (Ollama / LM Studio)',
    envVarName: 'LOCAL_LLM_BASE_URL',
    endpointLabel: '/api/llm/complete (Local OpenAI-compatible)',
    endpointUrl: 'http://localhost:11434/v1/chat/completions',
    consoleUrl: 'https://ollama.com',
    defaultModel: 'llama3.2',
    models: [],
    keyPlaceholder: 'No API key required',
    supportsVision: true,
    description:
      'Optional local LLM inference via Ollama or LM Studio using the OpenAI-compatible /v1/chat/completions API.',
  },
  {
    id: 'modal',
    name: 'Modal (Self-Hosted Cloud)',
    envVarName: 'MODAL_API_KEY',
    endpointLabel: '/api/llm/complete (Modal Serverless OpenAI-compatible)',
    endpointUrl: null,
    consoleUrl: MODAL_DEPLOY_GUIDE_URL,
    defaultModel: 'meta-llama/Meta-Llama-3-70B-Instruct',
    models: [],
    keyPlaceholder: 'Bearer token (optional)',
    supportsVision: true,
    description:
      'Self-hosted serverless GPU endpoint on Modal exposing an OpenAI-compatible /v1/chat/completions API (60s cold-start timeout).',
  },
] as const;

export const NON_VISION_MODEL_WARNING =
  'This model does not support image analysis. Please select a Vision model like Gemini, GPT-4o, or Claude 3.5.';

export const INVALID_GEMINI_MODEL_ERROR = 'Invalid Gemini model name';

const VALID_GEMINI_MODEL_RE =
  /^(?:google\/)?gemini-(?:1\.5-flash(?:-8b)?|1\.5-pro|2\.0-flash(?:-lite|-exp)?|2\.0-pro(?:-exp)?|2\.5-flash(?:-lite)?|2\.5-pro)(?:-(?:001|002|latest|exp|preview)(?:-[\w-]+)?)?$/i;

const NON_VISION_MODEL_NAME_RE =
  /(?:^|[\/_-])(?:recraft|flux|sdxl|stable-diffusion|midjourney|dall-e|imagen|ideogram|kandinsky|playground-v|whisper|tts|text-embedding|embedding|bge-|rerank|deepseek-chat|deepseek-reasoner|deepseek-r1|o1-mini|o3-mini|codestral|qwen-2\.5-coder|mistral-7b|mixtral-8x)(?:$|[\/_.-]|\d)/i;

/**
 * Validates that any model identifier containing "gemini" conforms to an official
 * Google Gemini model format (e.g. `gemini-1.5-flash`, `gemini-2.0-flash`).
 */
export function isValidGeminiModelName(model: string): boolean {
  const trimmed = model.trim();
  if (!trimmed) return false;
  if (!trimmed.toLowerCase().includes('gemini')) return true;
  return VALID_GEMINI_MODEL_RE.test(trimmed);
}

/**
 * Determines whether a selected provider + model supports multimodal image analysis.
 * Rejects text-only providers (e.g. DeepSeek) and non-vision / image-gen models (e.g. `recraft`, `flux`, `sdxl`).
 */
export function isVisionCapableModel(
  providerId: LlmProviderId,
  model?: string | null,
): boolean {
  const meta = getProviderMeta(providerId);
  if (!meta.supportsVision) return false;
  const trimmed = typeof model === 'string' ? model.trim() : '';
  if (!trimmed) return true;
  if (NON_VISION_MODEL_NAME_RE.test(trimmed)) {
    return false;
  }
  return true;
}

export function normalizeProviderModel(
  providerId: LlmProviderId,
  model?: string | null,
): string {
  const meta = getProviderMeta(providerId);
  const trimmed = typeof model === 'string' ? model.trim() : '';
  if (!trimmed) return meta.defaultModel;
  if (trimmed.toLowerCase().includes('gemini') && !isValidGeminiModelName(trimmed)) {
    return providerId === 'openrouter'
      ? 'google/gemini-2.0-flash-001'
      : getProviderMeta('google').defaultModel;
  }
  return trimmed;
}

export interface SuggestedModelOption {
  id: string;
  label: string;
  hint?: string;
}

export interface ProviderPresetMeta {
  id: LlmProviderId;
  displayName: string;
  defaultBaseUrl: string;
  baseUrlPlaceholder?: string;
  helperLink?: {
    label: string;
    url: string;
  };
  suggestedModels: readonly SuggestedModelOption[];
}

export interface ProviderGroupMeta {
  id: 'uncensored' | 'standard' | 'local';
  label: string;
  badge?: string;
  providers: readonly ProviderPresetMeta[];
}

export const GLOBAL_SETTINGS_PROVIDER_GROUPS: readonly ProviderGroupMeta[] = [
  {
    id: 'uncensored',
    label: 'Uncensored & Abliterated',
    badge: 'Suggested',
    providers: [
      {
        id: 'openrouter',
        displayName: 'OpenRouter (Uncensored)',
        defaultBaseUrl: 'https://openrouter.ai/api/v1',
        suggestedModels: [
          {
            id: 'cognitivecomputations/dolphin-mistral-24b-venice-edition',
            label: 'cognitivecomputations/dolphin-mistral-24b-venice-edition',
            hint: 'Uncensored · Venice Edition',
          },
          {
            id: 'sao10k/l3-lunaris-8b',
            label: 'sao10k/l3-lunaris-8b',
            hint: 'Uncensored · Fast 8B',
          },
          {
            id: 'nousresearch/hermes-4-405b',
            label: 'nousresearch/hermes-4-405b',
            hint: 'Uncensored · Flagship 405B',
          },
        ],
      },
      {
        id: 'abliteration',
        displayName: 'Abliteration API',
        defaultBaseUrl: 'https://api.abliteration.ai/v1',
        suggestedModels: [
          {
            id: 'abliterated-model-large-v2',
            label: 'abliterated-model-large-v2',
            hint: 'for text',
          },
          {
            id: 'abliterated-model',
            label: 'abliterated-model',
            hint: 'for vision/image analysis',
          },
        ],
      },
    ],
  },
  {
    id: 'standard',
    label: 'Standard Providers',
    providers: [
      {
        id: 'google',
        displayName: 'Google (Gemini)',
        defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta',
        suggestedModels: [
          {
            id: 'gemini-1.5-flash',
            label: 'gemini-1.5-flash',
            hint: 'Fast multimodal',
          },
          {
            id: 'gemini-1.5-pro',
            label: 'gemini-1.5-pro',
            hint: 'High accuracy',
          },
        ],
      },
      {
        id: 'openai',
        displayName: 'OpenAI',
        defaultBaseUrl: 'https://api.openai.com/v1',
        suggestedModels: [
          { id: 'gpt-4o', label: 'gpt-4o', hint: 'Multimodal flagship' },
          { id: 'gpt-4o-mini', label: 'gpt-4o-mini', hint: 'Fast & lightweight' },
          { id: 'gpt-4.1', label: 'gpt-4.1' },
          { id: 'o4-mini', label: 'o4-mini' },
        ],
      },
      {
        id: 'anthropic',
        displayName: 'Anthropic',
        defaultBaseUrl: 'https://api.anthropic.com/v1',
        suggestedModels: [
          {
            id: 'claude-3-5-sonnet-latest',
            label: 'claude-3-5-sonnet-latest',
            hint: 'Multimodal',
          },
          {
            id: 'claude-3-7-sonnet-latest',
            label: 'claude-3-7-sonnet-latest',
          },
          {
            id: 'claude-3-5-haiku-latest',
            label: 'claude-3-5-haiku-latest',
          },
        ],
      },
    ],
  },
  {
    id: 'local',
    label: 'Local & Custom',
    providers: [
      {
        id: 'local',
        displayName: 'Local (Ollama / LM Studio)',
        defaultBaseUrl: DEFAULT_LOCAL_LLM_BASE_URL,
        baseUrlPlaceholder: DEFAULT_LOCAL_LLM_BASE_URL,
        suggestedModels: [],
      },
      {
        id: 'modal',
        displayName: 'Modal (Self-Hosted Cloud)',
        defaultBaseUrl: '',
        baseUrlPlaceholder: MODAL_BASE_URL_PLACEHOLDER,
        helperLink: {
          label: 'How to deploy with Modal',
          url: MODAL_DEPLOY_GUIDE_URL,
        },
        suggestedModels: [],
      },
    ],
  },
] as const;

export function getProviderPresetMeta(
  providerId: LlmProviderId,
): ProviderPresetMeta {
  for (const group of GLOBAL_SETTINGS_PROVIDER_GROUPS) {
    const found = group.providers.find((p) => p.id === providerId);
    if (found) return found;
  }
  const meta = getProviderMeta(providerId);
  const fallbackBaseUrl = meta.endpointUrl
    ? meta.endpointUrl
        .replace(/\/chat\/completions$/i, '')
        .replace(/\/messages$/i, '')
    : '';
  return {
    id: meta.id,
    displayName: meta.name,
    defaultBaseUrl: fallbackBaseUrl,
    suggestedModels: meta.models.map((id) => ({ id, label: id })),
  };
}

export function getProviderMeta(providerId: LlmProviderId): LlmProviderMeta {
  const found = LLM_PROVIDERS.find((p) => p.id === providerId);
  return (
    found ??
    LLM_PROVIDERS.find((p) => p.id === 'google') ??
    LLM_PROVIDERS[0]
  );
}

export type OpenAiContentPart =
  | { type: 'text'; text: string }
  | { type: 'image_url'; image_url: { url: string } };

export interface OpenAiCompatibleRequestSpec {
  url: string;
  headers: Record<string, string>;
  body: {
    model: string;
    messages: Array<{
      role: 'system' | 'user';
      content: string | OpenAiContentPart[];
    }>;
  };
}

/**
 * Resolves the Chat Completions endpoint URL from a custom OpenAI-compatible baseUrl.
 */
export function resolveOpenAiChatCompletionsUrl(baseUrl: string): string {
  const clean = normalizeBaseUrl(baseUrl);
  if (/\/chat\/completions$/i.test(clean)) return clean;
  return `${clean}/chat/completions`;
}

/**
 * Resolves the OpenAI-compatible `/v1/chat/completions` endpoint for a Local AI server
 * (Ollama or LM Studio), defaulting to `http://localhost:11434/v1/chat/completions`.
 */
export function resolveLocalChatCompletionsUrl(baseUrl?: string): string {
  const clean = normalizeBaseUrl(baseUrl?.trim() || DEFAULT_LOCAL_LLM_BASE_URL);
  if (/\/chat\/completions$/i.test(clean)) return clean;
  if (/\/v1$/i.test(clean)) return `${clean}/chat/completions`;
  return `${clean}/v1/chat/completions`;
}

/**
 * Resolves the Ollama `/api/tags` endpoint URL from a configured local baseUrl
 * (defaults to `http://localhost:11434/api/tags`).
 */
export function resolveLocalTagsUrl(baseUrl?: string): string {
  const raw = (baseUrl?.trim() || DEFAULT_LOCAL_LLM_BASE_URL).replace(/\/+$/, '');
  try {
    const parsed = new URL(raw);
    return `${parsed.origin}/api/tags`;
  } catch {
    return 'http://localhost:11434/api/tags';
  }
}

/**
 * Resolves the Anthropic Messages endpoint URL from a custom Anthropic baseUrl.
 */
export function resolveAnthropicMessagesUrl(baseUrl: string): string {
  const clean = normalizeBaseUrl(baseUrl);
  if (/\/messages$/i.test(clean)) return clean;
  if (/\/v1$/i.test(clean)) return `${clean}/messages`;
  return `${clean}/v1/messages`;
}

/**
 * Resolves the `/models` discovery endpoint URL from a custom provider baseUrl.
 */
export function resolveModelsEndpointUrl(
  baseUrl: string,
  providerType: CustomProviderType = 'openai',
): string {
  let clean = normalizeBaseUrl(baseUrl);
  clean = clean
    .replace(/\/chat\/completions$/i, '')
    .replace(/\/messages$/i, '')
    .replace(/\/models$/i, '');
  if (providerType === 'anthropic' && !/\/v1$/i.test(clean)) {
    return `${clean}/v1/models`;
  }
  return `${clean}/models`;
}

/**
 * Normalizes model listing responses from OpenAI, OpenRouter, Anthropic, Ollama,
 * Groq, Together, LM Studio, and other compatible providers into `{ id, name }[]`.
 */
export function parseAvailableModelsResponse(
  payload: unknown,
): AvailableModelOption[] {
  const rawList: unknown[] = Array.isArray(payload)
    ? payload
    : payload &&
        typeof payload === 'object' &&
        Array.isArray((payload as { data?: unknown }).data)
      ? ((payload as { data: unknown[] }).data ?? [])
      : payload &&
          typeof payload === 'object' &&
          Array.isArray((payload as { models?: unknown }).models)
        ? ((payload as { models: unknown[] }).models ?? [])
        : [];

  const seen = new Set<string>();
  const models: AvailableModelOption[] = [];

  for (const item of rawList) {
    if (typeof item === 'string' && item.trim()) {
      const id = item.trim();
      if (!seen.has(id)) {
        seen.add(id);
        models.push({ id, name: id });
      }
      continue;
    }
    if (!item || typeof item !== 'object') continue;
    const rec = item as {
      id?: unknown;
      name?: unknown;
      display_name?: unknown;
      model?: unknown;
    };
    const rawId =
      typeof rec.id === 'string' && rec.id.trim()
        ? rec.id.trim()
        : typeof rec.model === 'string' && rec.model.trim()
          ? rec.model.trim()
          : typeof rec.name === 'string' && rec.name.trim()
            ? rec.name.trim()
            : '';
    if (!rawId || seen.has(rawId)) continue;
    seen.add(rawId);

    const rawName =
      typeof rec.name === 'string' && rec.name.trim()
        ? rec.name.trim()
        : typeof rec.display_name === 'string' && rec.display_name.trim()
          ? rec.display_name.trim()
          : rawId;

    models.push({ id: rawId, name: rawName });
  }

  return models.sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Builds an upstream OpenAI-compatible Chat Completions request for OpenAI, OpenRouter,
 * DeepSeek, Mistral, or any custom OpenAI-compatible provider baseUrl (e.g., Ollama, LM Studio, Groq).
 */
export function buildOpenAiCompatibleRequest(params: {
  provider:
    | 'openai'
    | 'openrouter'
    | 'abliteration'
    | 'deepseek'
    | 'mistral'
    | 'local'
    | 'modal';
  apiKey: string;
  model: string;
  promptText: string;
  images: ParsedInlineImage[];
  systemPrompt?: string;
  origin?: string;
  baseUrl?: string;
}): OpenAiCompatibleRequestSpec {
  const {
    provider,
    apiKey,
    model,
    promptText,
    images,
    systemPrompt,
    origin,
    baseUrl,
  } = params;
  const meta = getProviderMeta(provider);
  const url =
    provider === 'local'
      ? resolveLocalChatCompletionsUrl(baseUrl || DEFAULT_LOCAL_LLM_BASE_URL)
      : provider === 'modal'
        ? resolveLocalChatCompletionsUrl(baseUrl || '')
        : baseUrl?.trim()
          ? resolveOpenAiChatCompletionsUrl(baseUrl)
          : meta.endpointUrl!;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (provider !== 'local' && apiKey.trim()) {
    headers.Authorization = `Bearer ${apiKey.trim()}`;
  }

  if (
    provider !== 'local' &&
    provider !== 'modal' &&
    (provider === 'openrouter' || url.toLowerCase().includes('openrouter.ai'))
  ) {
    if (origin) {
      headers['HTTP-Referer'] = origin;
    }
    headers['X-Title'] = 'Traceboard Image OSINT Canvas';
  }

  const supportsVision =
    provider === 'local' || provider === 'modal' || baseUrl?.trim()
      ? true
      : meta.supportsVision;

  let content: string | OpenAiContentPart[];
  if (images.length > 0 && supportsVision) {
    content = [
      { type: 'text', text: promptText },
      ...images.map((img) => ({
        type: 'image_url' as const,
        image_url: {
          url: `data:${img.mimeType};base64,${img.data}`,
        },
      })),
    ];
  } else if (images.length > 0 && !supportsVision) {
    content =
      `${promptText}\n\n` +
      `[Attachment note: ${images.length} image frame(s) were wired, but ${meta.name} text models inspect text, OCR, and EXIF metadata context rather than raw pixels.]`;
  } else {
    content = promptText;
  }

  const messages: OpenAiCompatibleRequestSpec['body']['messages'] = [];
  if (systemPrompt?.trim()) {
    messages.push({
      role: 'system',
      content: systemPrompt.trim(),
    });
  }
  messages.push({
    role: 'user',
    content,
  });

  return {
    url,
    headers,
    body: {
      model: model.trim() || meta.defaultModel,
      messages,
    },
  };
}

export type AnthropicContentPart =
  | {
      type: 'image';
      source: {
        type: 'base64';
        media_type: string;
        data: string;
      };
    }
  | {
      type: 'text';
      text: string;
    };

export interface AnthropicRequestSpec {
  url: string;
  headers: Record<string, string>;
  body: {
    model: string;
    max_tokens: number;
    system?: string;
    messages: Array<{
      role: 'user';
      content: AnthropicContentPart[];
    }>;
  };
}

/**
 * Builds an upstream Anthropic Messages API multimodal request (supports custom baseUrl).
 */
export function buildAnthropicRequest(params: {
  apiKey: string;
  model: string;
  promptText: string;
  images: ParsedInlineImage[];
  systemPrompt?: string;
  baseUrl?: string;
}): AnthropicRequestSpec {
  const { apiKey, model, promptText, images, systemPrompt, baseUrl } = params;
  const meta = getProviderMeta('anthropic');
  const url = baseUrl?.trim()
    ? resolveAnthropicMessagesUrl(baseUrl)
    : meta.endpointUrl!;

  const content: AnthropicContentPart[] = [
    ...images.map((img) => ({
      type: 'image' as const,
      source: {
        type: 'base64' as const,
        media_type: img.mimeType,
        data: img.data,
      },
    })),
    {
      type: 'text' as const,
      text: promptText,
    },
  ];

  const body: AnthropicRequestSpec['body'] = {
    model: model.trim() || meta.defaultModel,
    max_tokens: 2048,
    messages: [
      {
        role: 'user',
        content,
      },
    ],
  };

  if (systemPrompt?.trim()) {
    body.system = systemPrompt.trim();
  }

  return {
    url,
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': apiKey.trim(),
      'anthropic-version': '2023-06-01',
    },
    body,
  };
}

export function extractOpenAiResponseText(payload: unknown): string {
  if (!payload || typeof payload !== 'object') return '';
  const choices = (payload as { choices?: unknown }).choices;
  if (!Array.isArray(choices) || choices.length === 0) return '';
  const first = choices[0] as {
    message?: { content?: unknown };
  };
  const content = first?.message?.content;
  if (typeof content === 'string') return content.trim();
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === 'string') return part;
        if (part && typeof part === 'object' && 'text' in part) {
          const textVal = (part as { text?: unknown }).text;
          return typeof textVal === 'string' ? textVal : '';
        }
        return '';
      })
      .join('\n')
      .trim();
  }
  return '';
}

export function extractAnthropicResponseText(payload: unknown): string {
  if (!payload || typeof payload !== 'object') return '';
  const content = (payload as { content?: unknown }).content;
  if (!Array.isArray(content)) return '';
  return content
    .filter(
      (block): block is { type: string; text: string } =>
        Boolean(block) &&
        typeof block === 'object' &&
        (block as { type?: unknown }).type === 'text' &&
        typeof (block as { text?: unknown }).text === 'string',
    )
    .map((block) => block.text)
    .join('\n')
    .trim();
}

export function readApiErrorMessage(payload: unknown, fallbackStatus: number): string {
  if (payload && typeof payload === 'object') {
    const rec = payload as {
      error?: { message?: unknown } | string;
      message?: unknown;
    };
    if (typeof rec.error === 'string' && rec.error.trim()) return rec.error;
    if (
      rec.error &&
      typeof rec.error === 'object' &&
      typeof rec.error.message === 'string' &&
      rec.error.message.trim()
    ) {
      return rec.error.message;
    }
    if (typeof rec.message === 'string' && rec.message.trim()) {
      return rec.message;
    }
  }
  return `Provider request failed with HTTP ${fallbackStatus}.`;
}

export interface GeminiServerRequestSpec {
  url: string;
  headers: Record<string, string>;
  body: {
    model: string;
    promptText: string;
    images: ParsedInlineImage[];
    systemPrompt?: string;
    apiKey?: string;
  };
}

/**
 * Builds a server-side Gemini API proxy request payload.
 */
export function buildGeminiServerRequest(params: {
  model: string;
  promptText: string;
  images: ParsedInlineImage[];
  systemPrompt?: string;
  apiKey?: string;
}): GeminiServerRequestSpec {
  const meta = getProviderMeta('google');
  const resolvedModel = params.model.trim() || meta.defaultModel;
  const resolvedApiKey = params.apiKey?.trim() || getGlobalApiKey('google');
  return {
    url: '/api/gemini/generate',
    headers: {
      'Content-Type': 'application/json',
      ...(resolvedApiKey ? { 'x-api-key': resolvedApiKey } : {}),
    },
    body: {
      model: resolvedModel,
      promptText: params.promptText,
      images: params.images,
      ...(params.systemPrompt?.trim()
        ? { systemPrompt: params.systemPrompt.trim() }
        : {}),
      ...(resolvedApiKey ? { apiKey: resolvedApiKey } : {}),
    },
  };
}

export interface LlmProxyRequestSpec {
  url: string;
  headers: Record<string, string>;
  body: {
    provider: LlmProviderId;
    model: string;
    promptText: string;
    images: ParsedInlineImage[];
    systemPrompt?: string;
    apiKey?: string;
    baseUrl?: string;
    providerType?: CustomProviderType;
  };
}

/**
 * Builds a unified server-side LLM proxy request payload.
 * Pulls `baseUrl`, `apiKey`, `providerType`, and `model` from the selected custom provider
 * (or falls back to global legacy provider settings) and forwards the API key via both
 * the `x-api-key` header and JSON body.
 */
export function buildLlmProxyRequest(params: {
  provider?: LlmProviderId;
  apiKey?: string;
  model?: string;
  baseUrl?: string;
  providerType?: CustomProviderType;
  promptText: string;
  images: ParsedInlineImage[];
  systemPrompt?: string;
}): LlmProxyRequestSpec {
  const globalSettings = readGlobalSettings();
  const activeCustom = getActiveCustomProvider(globalSettings);
  const resolvedProvider = params.provider ?? globalSettings.provider;
  const isLocalProvider = resolvedProvider === 'local';
  const isModalProvider = resolvedProvider === 'modal';

  const resolvedBaseUrl = isLocalProvider
    ? normalizeBaseUrl(
        params.baseUrl?.trim() ||
          globalSettings.localBaseUrl ||
          globalSettings.baseUrl ||
          DEFAULT_LOCAL_LLM_BASE_URL,
      )
    : isModalProvider
      ? normalizeBaseUrl(
          params.baseUrl?.trim() ||
            globalSettings.modalBaseUrl ||
            globalSettings.baseUrl ||
            '',
        )
      : params.baseUrl !== undefined
        ? normalizeBaseUrl(params.baseUrl)
        : activeCustom?.baseUrl || globalSettings.baseUrl || '';
  const resolvedProviderType: CustomProviderType | undefined =
    isLocalProvider || isModalProvider
      ? undefined
      : params.providerType ??
        (resolvedBaseUrl
          ? activeCustom?.providerType || globalSettings.providerType || 'openai'
          : undefined);

  const rawModel =
    params.model ??
    (isLocalProvider
      ? globalSettings.providerConfigs.local?.model || globalSettings.model
      : isModalProvider
        ? globalSettings.providerConfigs.modal?.model || globalSettings.model
        : activeCustom?.model ?? globalSettings.model) ??
    '';
  const resolvedModel =
    isLocalProvider || isModalProvider || resolvedBaseUrl
      ? rawModel.trim() || getProviderMeta(resolvedProvider).defaultModel
      : normalizeProviderModel(resolvedProvider, rawModel);

  const resolvedApiKey = isLocalProvider
    ? ''
    : params.apiKey?.trim() ||
      (isModalProvider
        ? globalSettings.providerConfigs.modal?.apiKey?.trim() || ''
        : '') ||
      (resolvedBaseUrl ? activeCustom?.apiKey?.trim() || '' : '') ||
      getGlobalApiKey(resolvedProvider);

  return {
    url:
      isLocalProvider || isModalProvider
        ? '/api/llm/complete'
        : '/api/llm/generate',
    headers: {
      'Content-Type': 'application/json',
      ...(resolvedApiKey ? { 'x-api-key': resolvedApiKey } : {}),
    },
    body: {
      provider: resolvedProvider,
      model: resolvedModel,
      promptText: params.promptText,
      images: params.images,
      ...(params.systemPrompt?.trim()
        ? { systemPrompt: params.systemPrompt.trim() }
        : {}),
      ...(resolvedApiKey ? { apiKey: resolvedApiKey } : {}),
      ...(resolvedBaseUrl ? { baseUrl: resolvedBaseUrl } : {}),
      ...(resolvedBaseUrl && resolvedProviderType
        ? { providerType: resolvedProviderType }
        : {}),
    },
  };
}

const CLIENT_AI_TIMEOUT_MS = 60_000;

/**
 * Fetches available models from a custom provider via the backend `/api/providers/models` proxy.
 */
export async function fetchProviderModels(params: {
  baseUrl: string;
  apiKey: string;
  providerType: CustomProviderType;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<AvailableModelOption[]> {
  const cleanBaseUrl = normalizeBaseUrl(params.baseUrl);
  if (!cleanBaseUrl) {
    throw new Error('Base URL is required to fetch models.');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? 20_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let res: Response;
  try {
    res = await fetchFn('/api/providers/models', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.apiKey.trim() ? { 'x-api-key': params.apiKey.trim() } : {}),
      },
      body: JSON.stringify({
        baseUrl: cleanBaseUrl,
        apiKey: params.apiKey.trim(),
        providerType: params.providerType,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error(
        `Model list request timed out after ${Math.round(timeoutMs / 1000)}s.`,
      );
    }
    throw new Error(
      error instanceof Error
        ? `Network error fetching models: ${error.message}`
        : 'Network error fetching models.',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: {
    models?: unknown;
    error?: unknown;
    message?: unknown;
  } | null = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText) as {
        models?: unknown;
        error?: unknown;
        message?: unknown;
      };
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    const errMsg =
      (json && readApiErrorMessage(json, res.status)) ||
      `Failed to fetch models (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return parseAvailableModelsResponse(json?.models ?? json);
}

/**
 * Checks local Ollama / LM Studio availability via `GET /api/local/status`
 * (which pings `http://localhost:11434/api/tags` by default) and returns installed models.
 * Shows a toast notification when the local AI server cannot be reached.
 */
export async function fetchLocalModels(params?: {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<{
  models: AvailableModelOption[];
  baseUrl: string;
  endpoint: string;
}> {
  const cleanBaseUrl = normalizeBaseUrl(
    params?.baseUrl?.trim() || DEFAULT_LOCAL_LLM_BASE_URL,
  );
  const fetchFn = params?.fetchImpl ?? fetch;
  const timeoutMs = params?.timeoutMs ?? 8_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const statusUrl =
    cleanBaseUrl && cleanBaseUrl !== DEFAULT_LOCAL_LLM_BASE_URL
      ? `/api/local/status?baseUrl=${encodeURIComponent(cleanBaseUrl)}`
      : '/api/local/status';

  let res: Response;
  try {
    res = await fetchFn(statusUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
  } catch {
    showToast(LOCAL_AI_CONNECTION_ERROR_MESSAGE, 'error');
    throw new LocalAiConnectionError(LOCAL_AI_CONNECTION_ERROR_MESSAGE);
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: {
    ok?: boolean;
    models?: unknown;
    baseUrl?: unknown;
    endpoint?: unknown;
    error?: unknown;
    code?: unknown;
  } | null = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText) as {
        ok?: boolean;
        models?: unknown;
        baseUrl?: unknown;
        endpoint?: unknown;
        error?: unknown;
        code?: unknown;
      };
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    const isConnectionFailure =
      json?.code === LOCAL_AI_CONNECTION_ERROR_CODE ||
      res.status === 502 ||
      res.status === 503 ||
      res.status === 504;
    if (isConnectionFailure) {
      showToast(LOCAL_AI_CONNECTION_ERROR_MESSAGE, 'error');
      throw new LocalAiConnectionError(
        LOCAL_AI_CONNECTION_ERROR_MESSAGE,
        res.status,
      );
    }
    const errMsg =
      (json && readApiErrorMessage(json, res.status)) ||
      `Failed to query local models (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  const models = parseAvailableModelsResponse(json?.models ?? json);
  return {
    models,
    baseUrl:
      typeof json?.baseUrl === 'string' && json.baseUrl.trim()
        ? json.baseUrl.trim()
        : cleanBaseUrl,
    endpoint:
      typeof json?.endpoint === 'string' && json.endpoint.trim()
        ? json.endpoint.trim()
        : resolveLocalTagsUrl(cleanBaseUrl),
  };
}

/**
 * Executes a multimodal OSINT inspection request via the backend API proxy layer
 * (`/api/llm/generate` for cloud/custom providers, `/api/llm/complete` for Local AI).
 * Pulls the active provider (`baseUrl`, `apiKey`, `providerType`, `model`) from global localStorage settings.
 */
export async function runMultiProviderAnalysis(params: {
  provider?: LlmProviderId;
  apiKey?: string;
  model?: string;
  baseUrl?: string;
  providerType?: CustomProviderType;
  promptText: string;
  images: ParsedInlineImage[];
  systemPrompt?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<string> {
  const globalSettings = readGlobalSettings();
  const activeCustom = getActiveCustomProvider(globalSettings);
  const provider = params.provider ?? globalSettings.provider;
  const isLocalProvider = provider === 'local';
  const isModalProvider = provider === 'modal';
  const meta = getProviderMeta(provider);
  const resolvedBaseUrl = isLocalProvider
    ? normalizeBaseUrl(
        params.baseUrl?.trim() ||
          globalSettings.localBaseUrl ||
          globalSettings.baseUrl ||
          DEFAULT_LOCAL_LLM_BASE_URL,
      )
    : isModalProvider
      ? normalizeBaseUrl(
          params.baseUrl?.trim() ||
            globalSettings.modalBaseUrl ||
            globalSettings.baseUrl ||
            '',
        )
      : params.baseUrl !== undefined
        ? normalizeBaseUrl(params.baseUrl)
        : activeCustom?.baseUrl || globalSettings.baseUrl || '';
  const resolvedProviderType: CustomProviderType | undefined =
    isLocalProvider || isModalProvider
      ? undefined
      : params.providerType ??
        (resolvedBaseUrl
          ? activeCustom?.providerType || globalSettings.providerType || 'openai'
          : undefined);

  const rawModel =
    params.model ??
    (isLocalProvider
      ? globalSettings.providerConfigs.local?.model || globalSettings.model
      : isModalProvider
        ? globalSettings.providerConfigs.modal?.model || globalSettings.model
        : activeCustom?.model ?? globalSettings.model) ??
    '';
  const model =
    isLocalProvider || isModalProvider || resolvedBaseUrl
      ? rawModel.trim() || meta.defaultModel
      : normalizeProviderModel(provider, rawModel);
  const resolvedApiKey = isLocalProvider
    ? ''
    : params.apiKey?.trim() ||
      (isModalProvider
        ? globalSettings.providerConfigs.modal?.apiKey?.trim() || ''
        : '') ||
      (resolvedBaseUrl ? activeCustom?.apiKey?.trim() || '' : '') ||
      getGlobalApiKey(provider);

  const displayName =
    isLocalProvider || isModalProvider
      ? meta.name
      : activeCustom?.name || meta.name;

  if (
    params.images.length > 0 &&
    !isVisionCapableModel(
      isLocalProvider || isModalProvider || resolvedBaseUrl
        ? 'openai'
        : provider,
      model,
    )
  ) {
    throw new Error(NON_VISION_MODEL_WARNING);
  }

  const spec = buildLlmProxyRequest({
    provider,
    apiKey: isLocalProvider ? undefined : resolvedApiKey || undefined,
    model,
    baseUrl: resolvedBaseUrl || undefined,
    providerType: resolvedProviderType,
    promptText: params.promptText,
    images: params.images,
    systemPrompt: params.systemPrompt,
  });

  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs =
    params.timeoutMs ??
    (isModalProvider ? MODAL_REQUEST_TIMEOUT_MS + 5_000 : CLIENT_AI_TIMEOUT_MS);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let res: Response;
  try {
    res = await fetchFn(spec.url, {
      method: 'POST',
      headers: spec.headers,
      body: JSON.stringify(spec.body),
      signal: controller.signal,
    });
  } catch (error) {
    if (isLocalProvider) {
      showToast(LOCAL_AI_CONNECTION_ERROR_MESSAGE, 'error');
      throw new LocalAiConnectionError(LOCAL_AI_CONNECTION_ERROR_MESSAGE);
    }
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error(
        `${displayName} request timed out after ${Math.round(timeoutMs / 1000)}s. Check your network or API key.`,
      );
    }
    throw new Error(
      error instanceof Error
        ? `Network error contacting backend: ${error.message}`
        : 'Network error contacting backend.',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: {
    text?: unknown;
    error?: unknown;
    message?: unknown;
    code?: unknown;
  } | null = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText) as {
        text?: unknown;
        error?: unknown;
        message?: unknown;
        code?: unknown;
      };
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    if (
      isLocalProvider &&
      (json?.code === LOCAL_AI_CONNECTION_ERROR_CODE ||
        res.status === 502 ||
        res.status === 503 ||
        res.status === 504)
    ) {
      showToast(LOCAL_AI_CONNECTION_ERROR_MESSAGE, 'error');
      throw new LocalAiConnectionError(
        LOCAL_AI_CONNECTION_ERROR_MESSAGE,
        res.status,
      );
    }
    const errMsg =
      (json && readApiErrorMessage(json, res.status)) ||
      (rawText.trim() && !rawText.trim().startsWith('<')
        ? rawText.trim().slice(0, 300)
        : `Provider request failed with HTTP ${res.status}.`);
    if (res.status === 401) {
      const code =
        json && typeof json.code === 'string' && json.code.trim()
          ? json.code.trim()
          : MISSING_API_KEY_CODE;
      throw new ApiAuthError(errMsg || MISSING_API_KEY_MESSAGE, 401, code);
    }
    throw new Error(errMsg);
  }

  const text = json && typeof json.text === 'string' ? json.text.trim() : '';
  return text || `${displayName} returned an empty response for this inspection.`;
}
