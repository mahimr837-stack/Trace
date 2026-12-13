import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAnthropicRequest,
  buildGeminiServerRequest,
  buildLlmProxyRequest,
  buildOpenAiCompatibleRequest,
  DEFAULT_LOCAL_LLM_BASE_URL,
  extractAnthropicResponseText,
  extractOpenAiResponseText,
  fetchLocalModels,
  getProviderPresetMeta,
  GLOBAL_SETTINGS_PROVIDER_GROUPS,
  isLocalAiConnectionError,
  LLM_PROVIDERS,
  LOCAL_AI_CONNECTION_ERROR_CODE,
  LOCAL_AI_CONNECTION_ERROR_MESSAGE,
  MODAL_BASE_URL_PLACEHOLDER,
  MODAL_DEPLOY_GUIDE_URL,
  MODAL_REQUEST_TIMEOUT_MS,
  resolveLocalChatCompletionsUrl,
  resolveLocalTagsUrl,
  runMultiProviderAnalysis,
} from './llmProviders';
import { clearAllToasts, getActiveToasts } from './toast';

test('lists all nine expected LLM providers with server environment variable names', () => {
  assert.deepEqual(
    LLM_PROVIDERS.map((p) => p.name),
    [
      'Anthropic',
      'OpenAI',
      'OpenRouter',
      'Abliteration API',
      'Google',
      'DeepSeek',
      'Mistral',
      'Local (Ollama / LM Studio)',
      'Modal (Self-Hosted Cloud)',
    ],
  );
  assert.deepEqual(
    LLM_PROVIDERS.map((p) => p.envVarName),
    [
      'ANTHROPIC_API_KEY',
      'OPENAI_API_KEY',
      'OPENROUTER_API_KEY',
      'ABLITERATION_API_KEY',
      'GEMINI_API_KEY',
      'DEEPSEEK_API_KEY',
      'MISTRAL_API_KEY',
      'LOCAL_LLM_BASE_URL',
      'MODAL_API_KEY',
    ],
  );
  for (const provider of LLM_PROVIDERS) {
    assert.match(provider.consoleUrl, /^https:\/\//);
  }
});

test('groups Global Settings providers with Uncensored & Abliterated first and exact Base URL / model presets', () => {
  assert.deepEqual(
    GLOBAL_SETTINGS_PROVIDER_GROUPS.map((g) => ({
      label: g.label,
      badge: g.badge ?? null,
      providers: g.providers.map((p) => p.displayName),
    })),
    [
      {
        label: 'Uncensored & Abliterated',
        badge: 'Suggested',
        providers: ['OpenRouter (Uncensored)', 'Abliteration API'],
      },
      {
        label: 'Standard Providers',
        badge: null,
        providers: ['Google (Gemini)', 'OpenAI', 'Anthropic'],
      },
      {
        label: 'Local & Custom',
        badge: null,
        providers: ['Local (Ollama / LM Studio)', 'Modal (Self-Hosted Cloud)'],
      },
    ],
  );

  const openRouterPreset = getProviderPresetMeta('openrouter');
  assert.equal(openRouterPreset.defaultBaseUrl, 'https://openrouter.ai/api/v1');
  assert.deepEqual(
    openRouterPreset.suggestedModels.map((m) => m.id),
    [
      'cognitivecomputations/dolphin-mistral-24b-venice-edition',
      'sao10k/l3-lunaris-8b',
      'nousresearch/hermes-4-405b',
    ],
  );

  const abliterationPreset = getProviderPresetMeta('abliteration');
  assert.equal(abliterationPreset.defaultBaseUrl, 'https://api.abliteration.ai/v1');
  assert.deepEqual(
    abliterationPreset.suggestedModels.map((m) => m.id),
    ['abliterated-model-large-v2', 'abliterated-model'],
  );

  const googlePreset = getProviderPresetMeta('google');
  assert.equal(
    googlePreset.defaultBaseUrl,
    'https://generativelanguage.googleapis.com/v1beta',
  );
  assert.deepEqual(
    googlePreset.suggestedModels.map((m) => m.id),
    ['gemini-1.5-flash', 'gemini-1.5-pro'],
  );

  const abliterationSpec = buildOpenAiCompatibleRequest({
    provider: 'abliteration',
    apiKey: 'sk-ablit-test',
    model: 'abliterated-model-large-v2',
    promptText: 'Summarize breach indicators.',
    images: [],
  });
  assert.equal(
    abliterationSpec.url,
    'https://api.abliteration.ai/v1/chat/completions',
  );
  assert.equal(abliterationSpec.headers.Authorization, 'Bearer sk-ablit-test');

  const modalPreset = getProviderPresetMeta('modal');
  assert.equal(modalPreset.displayName, 'Modal (Self-Hosted Cloud)');
  assert.equal(modalPreset.baseUrlPlaceholder, MODAL_BASE_URL_PLACEHOLDER);
  assert.deepEqual(modalPreset.helperLink, {
    label: 'How to deploy with Modal',
    url: MODAL_DEPLOY_GUIDE_URL,
  });
  assert.equal(MODAL_REQUEST_TIMEOUT_MS, 60_000);

  // Modal OpenAI-compatible payload without auth
  const modalPublicSpec = buildOpenAiCompatibleRequest({
    provider: 'modal',
    apiKey: '',
    model: 'meta-llama/Meta-Llama-3-70B-Instruct',
    promptText: 'Summarize host findings.',
    images: [],
    baseUrl: 'https://alice--vllm-server.modal.run/v1',
  });
  assert.equal(
    modalPublicSpec.url,
    'https://alice--vllm-server.modal.run/v1/chat/completions',
  );
  assert.equal('Authorization' in modalPublicSpec.headers, false);

  // Modal OpenAI-compatible payload with optional bearer token
  const modalAuthedSpec = buildOpenAiCompatibleRequest({
    provider: 'modal',
    apiKey: 'modal-secret-token',
    model: 'meta-llama/Meta-Llama-3-70B-Instruct',
    promptText: 'Summarize host findings.',
    images: [],
    baseUrl: 'https://alice--vllm-server.modal.run/v1',
  });
  assert.equal(
    modalAuthedSpec.headers.Authorization,
    'Bearer modal-secret-token',
  );

  const modalProxySpec = buildLlmProxyRequest({
    provider: 'modal',
    baseUrl: 'https://alice--vllm-server.modal.run/v1',
    model: 'meta-llama/Meta-Llama-3-70B-Instruct',
    promptText: 'Inspect infrastructure.',
    images: [],
  });
  assert.equal(modalProxySpec.url, '/api/llm/complete');
  assert.equal(modalProxySpec.body.provider, 'modal');
  assert.equal(
    modalProxySpec.body.baseUrl,
    'https://alice--vllm-server.modal.run/v1',
  );
});

test('builds unified server-side LLM proxy request payload without client API key headers', () => {
  const anthropicProxySpec = buildLlmProxyRequest({
    provider: 'anthropic',
    model: 'claude-3-5-sonnet-latest',
    promptText: 'Inspect crane shadow azimuth.',
    images: [{ mimeType: 'image/png', data: 'BASE64PNG' }],
    systemPrompt: 'You are a GEOINT analyst.',
  });

  assert.equal(anthropicProxySpec.url, '/api/llm/generate');
  assert.deepEqual(anthropicProxySpec.headers, { 'Content-Type': 'application/json' });
  assert.deepEqual(anthropicProxySpec.body, {
    provider: 'anthropic',
    model: 'claude-3-5-sonnet-latest',
    promptText: 'Inspect crane shadow azimuth.',
    images: [{ mimeType: 'image/png', data: 'BASE64PNG' }],
    systemPrompt: 'You are a GEOINT analyst.',
  });

  const geminiSpec = buildGeminiServerRequest({
    model: 'gemini-1.5-flash',
    promptText: 'Inspect crane shadow azimuth.',
    images: [{ mimeType: 'image/png', data: 'BASE64PNG' }],
    systemPrompt: 'You are a GEOINT analyst.',
  });

  assert.equal(geminiSpec.url, '/api/gemini/generate');
  assert.deepEqual(geminiSpec.headers, { 'Content-Type': 'application/json' });
});

test('builds OpenAI-compatible multimodal Chat Completions payload for OpenAI and OpenRouter on server', () => {
  const openRouterSpec = buildOpenAiCompatibleRequest({
    provider: 'openrouter',
    apiKey: 'sk-or-test-key',
    model: 'anthropic/claude-3.5-sonnet',
    promptText: 'Inspect container lettering.',
    images: [{ mimeType: 'image/jpeg', data: 'BASE64JPEGDATA' }],
    origin: 'http://localhost:3000',
  });

  assert.equal(openRouterSpec.url, 'https://openrouter.ai/api/v1/chat/completions');
  assert.equal(openRouterSpec.headers.Authorization, 'Bearer sk-or-test-key');
  assert.equal(openRouterSpec.headers['HTTP-Referer'], 'http://localhost:3000');
  assert.equal(openRouterSpec.body.model, 'anthropic/claude-3.5-sonnet');
  const content = openRouterSpec.body.messages[0]?.content;
  assert.ok(Array.isArray(content));
  assert.deepEqual(content, [
    { type: 'text', text: 'Inspect container lettering.' },
    {
      type: 'image_url',
      image_url: { url: 'data:image/jpeg;base64,BASE64JPEGDATA' },
    },
  ]);

  const openAiSpec = buildOpenAiCompatibleRequest({
    provider: 'openai',
    apiKey: 'sk-openai-key',
    model: 'openai/gpt-4o',
    promptText: 'Check shadows.',
    images: [{ mimeType: 'image/png', data: 'PNGDATA' }],
  });

  assert.equal(openAiSpec.url, 'https://api.openai.com/v1/chat/completions');
  assert.equal(openAiSpec.headers.Authorization, 'Bearer sk-openai-key');
  assert.equal(openAiSpec.body.model, 'openai/gpt-4o');
  assert.ok(Array.isArray(openAiSpec.body.messages[0]?.content));
});

test('builds Anthropic multimodal Messages API payload and extracts text responses', () => {
  const spec = buildAnthropicRequest({
    apiKey: 'sk-ant-test',
    model: 'claude-3-5-sonnet-latest',
    promptText: 'Analyze port geometry.',
    images: [{ mimeType: 'image/webp', data: 'WEBPDATA' }],
  });

  assert.equal(spec.url, 'https://api.anthropic.com/v1/messages');
  assert.equal(spec.headers['x-api-key'], 'sk-ant-test');
  assert.equal(spec.headers['anthropic-version'], '2023-06-01');
  assert.equal(
    'anthropic-dangerous-direct-browser-access' in spec.headers,
    false,
  );
  assert.deepEqual(spec.body.messages[0]?.content, [
    {
      type: 'image',
      source: {
        type: 'base64',
        media_type: 'image/webp',
        data: 'WEBPDATA',
      },
    },
    {
      type: 'text',
      text: 'Analyze port geometry.',
    },
  ]);

  assert.equal(
    extractAnthropicResponseText({
      content: [{ type: 'text', text: 'Confirmed crane berth 4.' }],
    }),
    'Confirmed crane berth 4.',
  );

  assert.equal(
    extractOpenAiResponseText({
      choices: [{ message: { content: 'Detected vessel hull number.' } }],
    }),
    'Detected vessel hull number.',
  );
});

test('includes optional systemPrompt across OpenAI-compatible and Anthropic request payloads', () => {
  const openAiWithSystem = buildOpenAiCompatibleRequest({
    provider: 'openai',
    apiKey: 'sk-test',
    model: 'gpt-4o',
    promptText: 'Target Type: General OSINT\n\nalice@acme.io',
    images: [],
    systemPrompt: 'You are an elite OSINT investigator.',
  });
  assert.deepEqual(openAiWithSystem.body.messages, [
    { role: 'system', content: 'You are an elite OSINT investigator.' },
    { role: 'user', content: 'Target Type: General OSINT\n\nalice@acme.io' },
  ]);

  const anthropicWithSystem = buildAnthropicRequest({
    apiKey: 'sk-ant',
    model: 'claude-3-5-sonnet-latest',
    promptText: 'Target Type: Social Media\n\nalice@acme.io',
    images: [],
    systemPrompt: 'You are an elite OSINT investigator.',
  });
  assert.equal(anthropicWithSystem.body.system, 'You are an elite OSINT investigator.');
});

test('builds Local AI OpenAI /v1/chat/completions payload without Authorization header and resolves Ollama tags URL', () => {
  assert.equal(
    resolveLocalChatCompletionsUrl(DEFAULT_LOCAL_LLM_BASE_URL),
    'http://localhost:11434/v1/chat/completions',
  );
  assert.equal(
    resolveLocalChatCompletionsUrl('http://localhost:11434'),
    'http://localhost:11434/v1/chat/completions',
  );
  assert.equal(
    resolveLocalChatCompletionsUrl('http://localhost:1234/v1/'),
    'http://localhost:1234/v1/chat/completions',
  );
  assert.equal(
    resolveLocalTagsUrl('http://localhost:11434/v1'),
    'http://localhost:11434/api/tags',
  );
  assert.equal(
    resolveLocalTagsUrl('http://127.0.0.1:1234/v1'),
    'http://127.0.0.1:1234/api/tags',
  );

  // Even if an apiKey is accidentally passed, Local AI strips Authorization completely
  const localSpec = buildOpenAiCompatibleRequest({
    provider: 'local',
    apiKey: 'should-be-stripped',
    model: 'llama3.2:latest',
    promptText: 'Summarize passive DNS hits.',
    images: [],
    systemPrompt: 'You are an OSINT analyst.',
    baseUrl: 'http://localhost:11434/v1',
  });
  assert.equal(localSpec.url, 'http://localhost:11434/v1/chat/completions');
  assert.equal('Authorization' in localSpec.headers, false);
  assert.deepEqual(localSpec.body, {
    model: 'llama3.2:latest',
    messages: [
      { role: 'system', content: 'You are an OSINT analyst.' },
      { role: 'user', content: 'Summarize passive DNS hits.' },
    ],
  });

  // Proxy request routes local provider through /api/llm/complete with no x-api-key header
  const localProxySpec = buildLlmProxyRequest({
    provider: 'local',
    apiKey: 'should-not-forward',
    model: 'llama3.2:latest',
    baseUrl: 'http://localhost:11434/v1',
    promptText: 'Analyze target.',
    images: [],
  });
  assert.equal(localProxySpec.url, '/api/llm/complete');
  assert.equal('x-api-key' in localProxySpec.headers, false);
  assert.equal('apiKey' in localProxySpec.body, false);
  assert.equal(localProxySpec.body.provider, 'local');
  assert.equal(localProxySpec.body.baseUrl, 'http://localhost:11434/v1');
  assert.equal(localProxySpec.body.model, 'llama3.2:latest');
});

test('fetchLocalModels and runMultiProviderAnalysis emit toast on Local AI connection errors', async () => {
  clearAllToasts();

  const okLocalModels = await fetchLocalModels({
    baseUrl: 'http://localhost:11434/v1',
    fetchImpl: (async (url: string | URL | Request) => {
      assert.equal(String(url), '/api/local/status');
      return new Response(
        JSON.stringify({
          ok: true,
          baseUrl: 'http://localhost:11434/v1',
          endpoint: 'http://localhost:11434/api/tags',
          models: [
            { id: 'llama3.2:latest', name: 'llama3.2:latest' },
            { id: 'qwen2.5:14b', name: 'qwen2.5:14b' },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch,
  });
  assert.equal(okLocalModels.models.length, 2);
  assert.equal(getActiveToasts().length, 0);

  // Unreachable local server triggers exact toast message
  await assert.rejects(
    () =>
      fetchLocalModels({
        baseUrl: 'http://localhost:11434/v1',
        fetchImpl: (async () =>
          new Response(
            JSON.stringify({
              ok: false,
              error: 'Ollama not detected on localhost:11434',
              code: LOCAL_AI_CONNECTION_ERROR_CODE,
            }),
            { status: 503, headers: { 'Content-Type': 'application/json' } },
          )) as typeof fetch,
      }),
    (err: unknown) => {
      assert.equal(isLocalAiConnectionError(err), true);
      assert.equal((err as Error).message, LOCAL_AI_CONNECTION_ERROR_MESSAGE);
      return true;
    },
  );
  assert.equal(
    getActiveToasts().some(
      (t) =>
        t.variant === 'error' &&
        t.message === LOCAL_AI_CONNECTION_ERROR_MESSAGE,
    ),
    true,
  );

  clearAllToasts();

  // runMultiProviderAnalysis with local provider emits toast on 503 LOCAL_AI_UNREACHABLE
  await assert.rejects(
    () =>
      runMultiProviderAnalysis({
        provider: 'local',
        model: 'llama3.2',
        baseUrl: 'http://localhost:11434/v1',
        promptText: 'Test local completion.',
        images: [],
        fetchImpl: (async (url: string | URL | Request) => {
          assert.equal(String(url), '/api/llm/complete');
          return new Response(
            JSON.stringify({
              error: LOCAL_AI_CONNECTION_ERROR_MESSAGE,
              code: LOCAL_AI_CONNECTION_ERROR_CODE,
            }),
            { status: 503, headers: { 'Content-Type': 'application/json' } },
          );
        }) as typeof fetch,
      }),
    (err: unknown) => {
      assert.equal(isLocalAiConnectionError(err), true);
      assert.equal((err as Error).message, LOCAL_AI_CONNECTION_ERROR_MESSAGE);
      return true;
    },
  );
  assert.equal(
    getActiveToasts().some(
      (t) =>
        t.variant === 'error' &&
        t.message === LOCAL_AI_CONNECTION_ERROR_MESSAGE,
    ),
    true,
  );
  clearAllToasts();
});
