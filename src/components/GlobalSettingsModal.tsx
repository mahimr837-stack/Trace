import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  ChevronDown,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Settings,
  Trash2,
  X,
} from 'lucide-react';
import { useCanvasStore } from '../store/useCanvasStore';
import {
  inferLegacyProviderIdFromCustom,
  normalizeBaseUrl,
  readGlobalSettings,
  saveCustomProviders,
  saveGlobalSettings,
  type AvailableModelOption,
  type CustomProviderConfig,
  type CustomProviderType,
  type ProviderConfigEntry,
} from '../utils/globalSettings';
import {
  DEFAULT_LOCAL_LLM_BASE_URL,
  fetchLocalModels,
  fetchProviderModels,
  getProviderMeta,
  getProviderPresetMeta,
  GLOBAL_SETTINGS_PROVIDER_GROUPS,
  isVisionCapableModel,
  LOCAL_AI_DISCLAIMER,
  MODAL_BASE_URL_PLACEHOLDER,
  NON_VISION_MODEL_WARNING,
  UNCENSORED_PROVIDER_HELPER_TEXT,
  type LlmProviderId,
} from '../utils/llmProviders';

export interface GlobalSettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

interface ProviderFormState {
  editingId: string | null;
  name: string;
  baseUrl: string;
  apiKey: string;
  providerType: CustomProviderType;
}

const EMPTY_FORM: ProviderFormState = {
  editingId: null,
  name: '',
  baseUrl: '',
  apiKey: '',
  providerType: 'openai',
};

interface ApiKeysDraft {
  shodanApiKey: string;
  virusTotalKey: string;
  intelXKey: string;
  githubToken: string;
  telegramApiId: string;
  telegramApiHash: string;
  telegramSession: string;
}

type SettingsTab = 'providers' | 'apiKeys';

function resolveDisplayBaseUrlForProvider(
  providerId: LlmProviderId,
  storedBaseUrl: string,
  storedLocalBaseUrl: string,
  storedModalBaseUrl: string,
): string {
  if (providerId === 'local') {
    return storedLocalBaseUrl || DEFAULT_LOCAL_LLM_BASE_URL;
  }
  if (providerId === 'modal') {
    return storedModalBaseUrl || storedBaseUrl || '';
  }
  const preset = getProviderPresetMeta(providerId);
  return storedBaseUrl || preset.defaultBaseUrl;
}

/**
 * Resolves the `baseUrl` value persisted for a built-in provider so native server.ts
 * routes (e.g., Google Gemini REST, OpenRouter, Anthropic) are never broken when using
 * their standard default endpoints, while Abliteration API, Local AI, Modal, and custom proxy
 * URL overrides are forwarded cleanly.
 */
function resolvePersistedBaseUrlForBuiltIn(
  providerId: LlmProviderId,
  draftBaseUrl: string,
): string {
  const clean = normalizeBaseUrl(draftBaseUrl);
  if (providerId === 'local') {
    return clean || DEFAULT_LOCAL_LLM_BASE_URL;
  }
  if (providerId === 'modal') {
    return clean;
  }
  const preset = getProviderPresetMeta(providerId);
  if (providerId === 'abliteration') {
    return clean || preset.defaultBaseUrl;
  }
  if (!clean || clean === normalizeBaseUrl(preset.defaultBaseUrl)) {
    return '';
  }
  return clean;
}

function GlobalSettingsDialogContent({ onClose }: { onClose: () => void }) {
  const setModelConfig = useCanvasStore((state) => state.setModelConfig);
  const setShodanApiKey = useCanvasStore((state) => state.setShodanApiKey);

  const initialGlobal = readGlobalSettings();
  const [activeTab, setActiveTab] = useState<SettingsTab>('providers');
  const [selectedProvider, setSelectedProvider] = useState<LlmProviderId>(
    () => initialGlobal.provider,
  );
  const [isProviderDropdownOpen, setIsProviderDropdownOpen] = useState(false);
  const providerDropdownRef = useRef<HTMLDivElement | null>(null);
  const [builtInConfigs, setBuiltInConfigs] = useState<
    Record<LlmProviderId, ProviderConfigEntry>
  >(() => ({
    ...initialGlobal.providerConfigs,
    [initialGlobal.provider]: {
      apiKey:
        initialGlobal.provider === 'local'
          ? ''
          : initialGlobal.providerConfigs[initialGlobal.provider]?.apiKey ||
            initialGlobal.apiKey,
      model:
        initialGlobal.providerConfigs[initialGlobal.provider]?.model ||
        initialGlobal.model,
    },
  }));
  const [localBaseUrl, setLocalBaseUrl] = useState<string>(
    () => initialGlobal.localBaseUrl || DEFAULT_LOCAL_LLM_BASE_URL,
  );
  const [modalBaseUrl, setModalBaseUrl] = useState<string>(
    () => initialGlobal.modalBaseUrl || '',
  );
  const [providerBaseUrl, setProviderBaseUrl] = useState<string>(() =>
    resolveDisplayBaseUrlForProvider(
      initialGlobal.provider,
      initialGlobal.activeCustomProviderId ? '' : initialGlobal.baseUrl,
      initialGlobal.localBaseUrl || DEFAULT_LOCAL_LLM_BASE_URL,
      initialGlobal.modalBaseUrl || '',
    ),
  );
  const [showBuiltInApiKey, setShowBuiltInApiKey] = useState(false);
  const [localModels, setLocalModels] = useState<AvailableModelOption[]>([]);
  const [isFetchingLocalModels, setIsFetchingLocalModels] = useState(false);
  const [localModelsError, setLocalModelsError] = useState<string | null>(null);
  const [localStatusNote, setLocalStatusNote] = useState<string | null>(null);
  const [modalModels, setModalModels] = useState<AvailableModelOption[]>([]);
  const [isFetchingModalModels, setIsFetchingModalModels] = useState(false);
  const [modalModelsError, setModalModelsError] = useState<string | null>(null);

  const [providers, setProviders] = useState<CustomProviderConfig[]>(
    () => initialGlobal.customProviders,
  );
  const [activeProviderId, setActiveProviderId] = useState<string | null>(
    () => initialGlobal.activeCustomProviderId ?? null,
  );
  const [apiKeysDraft, setApiKeysDraft] = useState<ApiKeysDraft>({
    shodanApiKey: initialGlobal.shodanApiKey,
    virusTotalKey: initialGlobal.virusTotalKey,
    intelXKey: initialGlobal.intelXKey,
    githubToken: initialGlobal.githubToken,
    telegramApiId: initialGlobal.telegramApiId,
    telegramApiHash: initialGlobal.telegramApiHash,
    telegramSession: initialGlobal.telegramSession,
  });
  const [showFormApiKey, setShowFormApiKey] = useState(false);
  const [visibleKeys, setVisibleKeys] = useState<Record<keyof ApiKeysDraft, boolean>>({
    shodanApiKey: false,
    virusTotalKey: false,
    intelXKey: false,
    githubToken: false,
    telegramApiId: false,
    telegramApiHash: false,
    telegramSession: false,
  });

  const [isFormOpen, setIsFormOpen] = useState<boolean>(false);
  const [formState, setFormState] = useState<ProviderFormState>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);

  const [availableModels, setAvailableModels] = useState<AvailableModelOption[]>(
    [],
  );
  const [isFetchingModels, setIsFetchingModels] = useState(false);
  const [modelsError, setModelsError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const activeProvider = useMemo(
    () => providers.find((p) => p.id === activeProviderId) ?? null,
    [activeProviderId, providers],
  );

  const builtInMeta = useMemo(
    () => getProviderMeta(selectedProvider),
    [selectedProvider],
  );
  const builtInPreset = useMemo(
    () => getProviderPresetMeta(selectedProvider),
    [selectedProvider],
  );
  const isUncensoredSuggested =
    selectedProvider === 'openrouter' || selectedProvider === 'abliteration';
  const currentBuiltInConfig = builtInConfigs[selectedProvider] ?? {
    apiKey: '',
    model: builtInMeta.defaultModel,
  };
  const isLocalSelected = !activeProvider && selectedProvider === 'local';
  const isModalSelected = !activeProvider && selectedProvider === 'modal';

  const configuredKeyCount = useMemo(
    () =>
      [
        apiKeysDraft.shodanApiKey,
        apiKeysDraft.virusTotalKey,
        apiKeysDraft.intelXKey,
        apiKeysDraft.githubToken,
        apiKeysDraft.telegramApiId,
        apiKeysDraft.telegramApiHash,
        apiKeysDraft.telegramSession,
      ].filter((k) => k.trim().length > 0).length,
    [apiKeysDraft],
  );

  const syncToStoreAndStorage = useCallback(
    (
      nextProviders: CustomProviderConfig[],
      nextActiveId: string | null,
      nextApiKeys: ApiKeysDraft,
    ) => {
      const saved = saveCustomProviders({
        customProviders: nextProviders,
        activeCustomProviderId: nextActiveId,
        shodanApiKey: nextApiKeys.shodanApiKey,
        virusTotalKey: nextApiKeys.virusTotalKey,
        intelXKey: nextApiKeys.intelXKey,
        githubToken: nextApiKeys.githubToken,
        telegramApiId: nextApiKeys.telegramApiId,
        telegramApiHash: nextApiKeys.telegramApiHash,
        telegramSession: nextApiKeys.telegramSession,
      });
      setModelConfig({
        provider: saved.provider,
        apiKey: saved.apiKey,
        model: saved.model,
        baseUrl: saved.baseUrl,
        localBaseUrl: saved.localBaseUrl,
        modalBaseUrl: saved.modalBaseUrl,
        activeCustomProviderId: saved.activeCustomProviderId,
      });
      setShodanApiKey(saved.shodanApiKey);
    },
    [setModelConfig, setShodanApiKey],
  );

  const syncBuiltInToStoreAndStorage = useCallback(
    (
      nextProvider: LlmProviderId,
      nextBuiltInConfigs: Record<LlmProviderId, ProviderConfigEntry>,
      nextLocalBaseUrl: string,
      nextApiKeys: ApiKeysDraft,
      nextCustomProviders: CustomProviderConfig[] = providers,
      nextDraftBaseUrl?: string,
      nextModalBaseUrl: string = modalBaseUrl,
    ) => {
      const meta = getProviderMeta(nextProvider);
      const entry = nextBuiltInConfigs[nextProvider] ?? {
        apiKey: '',
        model: meta.defaultModel,
      };
      const cleanLocalUrl =
        normalizeBaseUrl(nextLocalBaseUrl) || DEFAULT_LOCAL_LLM_BASE_URL;
      const cleanModalUrl = normalizeBaseUrl(
        nextProvider === 'modal' && nextDraftBaseUrl !== undefined
          ? nextDraftBaseUrl
          : nextModalBaseUrl,
      );
      const effectiveDraftBaseUrl =
        nextDraftBaseUrl !== undefined
          ? nextDraftBaseUrl
          : nextProvider === 'local'
            ? cleanLocalUrl
            : nextProvider === 'modal'
              ? cleanModalUrl
              : getProviderPresetMeta(nextProvider).defaultBaseUrl;
      const persistedBaseUrl = resolvePersistedBaseUrlForBuiltIn(
        nextProvider,
        effectiveDraftBaseUrl,
      );
      const saved = saveGlobalSettings({
        provider: nextProvider,
        apiKey: nextProvider === 'local' ? '' : entry.apiKey,
        model: entry.model.trim() || meta.defaultModel,
        baseUrl: persistedBaseUrl,
        localBaseUrl: cleanLocalUrl,
        modalBaseUrl: cleanModalUrl,
        providerType: nextProvider === 'anthropic' ? 'anthropic' : 'openai',
        providerConfigs: nextBuiltInConfigs,
        customProviders: nextCustomProviders,
        activeCustomProviderId: null,
        shodanApiKey: nextApiKeys.shodanApiKey,
        virusTotalKey: nextApiKeys.virusTotalKey,
        intelXKey: nextApiKeys.intelXKey,
        githubToken: nextApiKeys.githubToken,
        telegramApiId: nextApiKeys.telegramApiId,
        telegramApiHash: nextApiKeys.telegramApiHash,
        telegramSession: nextApiKeys.telegramSession,
      });
      setModelConfig({
        provider: saved.provider,
        apiKey: saved.apiKey,
        model: saved.model,
        baseUrl: saved.baseUrl,
        localBaseUrl: saved.localBaseUrl,
        modalBaseUrl: saved.modalBaseUrl,
        activeCustomProviderId: null,
      });
      setShodanApiKey(saved.shodanApiKey);
    },
    [modalBaseUrl, providers, setModelConfig, setShodanApiKey],
  );

  const handleFetchModalModels = useCallback(async () => {
    const cleanUrl = normalizeBaseUrl(providerBaseUrl || modalBaseUrl);
    if (!cleanUrl || !/^https?:\/\//i.test(cleanUrl)) {
      setModalModelsError(
        `Enter your Modal deployment URL first (e.g., ${MODAL_BASE_URL_PLACEHOLDER}).`,
      );
      return;
    }
    setIsFetchingModalModels(true);
    setModalModelsError(null);
    try {
      const models = await fetchProviderModels({
        baseUrl: cleanUrl,
        apiKey: builtInConfigs.modal?.apiKey ?? '',
        providerType: 'openai',
        timeoutMs: 60_000,
      });
      setModalModels(models);
      if (models.length > 0) {
        const currentModalModel = builtInConfigs.modal?.model?.trim() || '';
        if (
          !currentModalModel ||
          !models.some((m) => m.id === currentModalModel)
        ) {
          const firstModelId = models[0].id;
          const nextConfigs: Record<LlmProviderId, ProviderConfigEntry> = {
            ...builtInConfigs,
            modal: {
              apiKey: builtInConfigs.modal?.apiKey ?? '',
              model: firstModelId,
            },
          };
          setBuiltInConfigs(nextConfigs);
          syncBuiltInToStoreAndStorage(
            'modal',
            nextConfigs,
            localBaseUrl,
            apiKeysDraft,
            providers,
            cleanUrl,
            cleanUrl,
          );
        }
      }
    } catch (error) {
      setModalModels([]);
      setModalModelsError(
        error instanceof Error
          ? error.message
          : 'Failed to fetch models from Modal endpoint.',
      );
    } finally {
      setIsFetchingModalModels(false);
    }
  }, [
    apiKeysDraft,
    builtInConfigs,
    localBaseUrl,
    modalBaseUrl,
    providerBaseUrl,
    providers,
    syncBuiltInToStoreAndStorage,
  ]);

  const handleFetchLocalModels = useCallback(async () => {
    setIsFetchingLocalModels(true);
    setLocalModelsError(null);
    setLocalStatusNote(null);
    try {
      const result = await fetchLocalModels({
        baseUrl: localBaseUrl.trim() || DEFAULT_LOCAL_LLM_BASE_URL,
      });
      setLocalModels(result.models);
      if (result.models.length > 0) {
        setLocalStatusNote(
          `Connected (${result.models.length} model${result.models.length === 1 ? '' : 's'} found)`,
        );
        const currentLocalModel = builtInConfigs.local?.model?.trim() || '';
        const hasMatch = result.models.some((m) => m.id === currentLocalModel);
        if (!currentLocalModel || !hasMatch) {
          const firstModelId = result.models[0].id;
          const nextConfigs: Record<LlmProviderId, ProviderConfigEntry> = {
            ...builtInConfigs,
            local: {
              apiKey: '',
              model: firstModelId,
            },
          };
          setBuiltInConfigs(nextConfigs);
          syncBuiltInToStoreAndStorage(
            'local',
            nextConfigs,
            localBaseUrl,
            apiKeysDraft,
          );
        }
      } else {
        setLocalStatusNote('Connected, but no installed local models were returned.');
      }
    } catch (error) {
      setLocalModels([]);
      setLocalModelsError(
        error instanceof Error
          ? error.message
          : 'Local AI not detected. Make sure Ollama is running and allow CORS.',
      );
    } finally {
      setIsFetchingLocalModels(false);
    }
  }, [
    apiKeysDraft,
    builtInConfigs,
    localBaseUrl,
    syncBuiltInToStoreAndStorage,
  ]);

  const loadModelsForProvider = useCallback(
    async (provider: CustomProviderConfig) => {
      setIsFetchingModels(true);
      setModelsError(null);
      try {
        const models = await fetchProviderModels({
          baseUrl: provider.baseUrl,
          apiKey: provider.apiKey,
          providerType: provider.providerType,
        });
        setAvailableModels(models);

        // If this provider has no selected model yet, auto-select the first available model
        if (!provider.model && models.length > 0) {
          const firstModelId = models[0].id;
          setProviders((prev) => {
            const next = prev.map((p) =>
              p.id === provider.id ? { ...p, model: firstModelId } : p,
            );
            syncToStoreAndStorage(next, provider.id, apiKeysDraft);
            return next;
          });
        }
      } catch (error) {
        setAvailableModels([]);
        setModelsError(
          error instanceof Error ? error.message : 'Failed to load models.',
        );
      } finally {
        setIsFetchingModels(false);
      }
    },
    [apiKeysDraft, syncToStoreAndStorage],
  );

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        if (isProviderDropdownOpen) {
          setIsProviderDropdownOpen(false);
          return;
        }
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isProviderDropdownOpen, onClose]);

  useEffect(() => {
    if (!isProviderDropdownOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (
        providerDropdownRef.current &&
        !providerDropdownRef.current.contains(event.target as Node)
      ) {
        setIsProviderDropdownOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    return () => document.removeEventListener('mousedown', handlePointerDown);
  }, [isProviderDropdownOpen]);

  // Fetch models automatically whenever the selected provider changes
  useEffect(() => {
    if (!activeProvider) {
      setAvailableModels([]);
      setModelsError(null);
      return;
    }
    setSearchQuery('');
    void loadModelsForProvider(activeProvider);
  }, [
    activeProvider?.id,
    activeProvider?.baseUrl,
    activeProvider?.apiKey,
    activeProvider?.providerType,
  ]);

  const filteredModels = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return availableModels;
    return availableModels.filter(
      (m) =>
        m.id.toLowerCase().includes(q) || m.name.toLowerCase().includes(q),
    );
  }, [availableModels, searchQuery]);

  const handleOpenAddForm = () => {
    setActiveTab('providers');
    setFormState(EMPTY_FORM);
    setFormError(null);
    setShowFormApiKey(false);
    setIsFormOpen(true);
  };

  const handleOpenEditForm = (provider: CustomProviderConfig) => {
    setActiveTab('providers');
    setFormState({
      editingId: provider.id,
      name: provider.name,
      baseUrl: provider.baseUrl,
      apiKey: provider.apiKey,
      providerType: provider.providerType,
    });
    setFormError(null);
    setShowFormApiKey(false);
    setIsFormOpen(true);
  };

  const handleSubmitProviderForm = () => {
    const name = formState.name.trim();
    const baseUrl = normalizeBaseUrl(formState.baseUrl);
    const apiKey = formState.apiKey.trim();

    if (!name) {
      setFormError('Provider name is required.');
      return;
    }
    if (!baseUrl || !/^https?:\/\//i.test(baseUrl)) {
      setFormError('Enter a valid http:// or https:// Base URL.');
      return;
    }

    let nextProviders: CustomProviderConfig[];
    let nextActiveId: string;

    if (formState.editingId) {
      nextActiveId = formState.editingId;
      nextProviders = providers.map((p) =>
        p.id === formState.editingId
          ? {
              ...p,
              name,
              baseUrl,
              apiKey,
              providerType: formState.providerType,
            }
          : p,
      );
    } else {
      const newProvider: CustomProviderConfig = {
        id: `custom-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        name,
        baseUrl,
        apiKey,
        providerType: formState.providerType,
        model: '',
      };
      nextActiveId = newProvider.id;
      nextProviders = [...providers, newProvider];
    }

    setProviders(nextProviders);
    setActiveProviderId(nextActiveId);
    setIsFormOpen(false);
    setFormState(EMPTY_FORM);
    setFormError(null);
    syncToStoreAndStorage(nextProviders, nextActiveId, apiKeysDraft);
  };

  const handleDeleteProvider = (providerId: string) => {
    const nextProviders = providers.filter((p) => p.id !== providerId);
    const nextActiveId =
      activeProviderId === providerId ? null : activeProviderId;
    setProviders(nextProviders);
    setActiveProviderId(nextActiveId);
    if (nextActiveId) {
      syncToStoreAndStorage(nextProviders, nextActiveId, apiKeysDraft);
    } else {
      syncBuiltInToStoreAndStorage(
        selectedProvider,
        builtInConfigs,
        localBaseUrl,
        apiKeysDraft,
        nextProviders,
      );
    }
  };

  const handleSelectBuiltInProvider = (providerId: LlmProviderId) => {
    const preset = getProviderPresetMeta(providerId);
    const meta = getProviderMeta(providerId);
    const nextBaseUrl =
      providerId === 'local'
        ? localBaseUrl || DEFAULT_LOCAL_LLM_BASE_URL
        : providerId === 'modal'
          ? modalBaseUrl || ''
          : preset.defaultBaseUrl;
    const existingEntry = builtInConfigs[providerId];
    const resolvedModel = existingEntry?.model?.trim()
      ? existingEntry.model.trim()
      : preset.suggestedModels[0]?.id || meta.defaultModel;
    const nextConfigs: Record<LlmProviderId, ProviderConfigEntry> = {
      ...builtInConfigs,
      [providerId]: {
        apiKey: providerId === 'local' ? '' : existingEntry?.apiKey ?? '',
        model: resolvedModel,
      },
    };

    setActiveTab('providers');
    setActiveProviderId(null);
    setSelectedProvider(providerId);
    setBuiltInConfigs(nextConfigs);
    setProviderBaseUrl(nextBaseUrl);
    setIsProviderDropdownOpen(false);
    setIsFormOpen(false);
    setFormError(null);
    setLocalModelsError(null);
    setLocalStatusNote(null);
    setModalModelsError(null);
    syncBuiltInToStoreAndStorage(
      providerId,
      nextConfigs,
      providerId === 'local' ? nextBaseUrl : localBaseUrl,
      apiKeysDraft,
      providers,
      nextBaseUrl,
      providerId === 'modal' ? nextBaseUrl : modalBaseUrl,
    );
  };

  const handleUpdateBuiltInField = (
    patch: Partial<ProviderConfigEntry>,
  ) => {
    const nextConfigs: Record<LlmProviderId, ProviderConfigEntry> = {
      ...builtInConfigs,
      [selectedProvider]: {
        ...(builtInConfigs[selectedProvider] ?? {
          apiKey: '',
          model: builtInMeta.defaultModel,
        }),
        ...patch,
      },
    };
    setBuiltInConfigs(nextConfigs);
    setActiveProviderId(null);
    syncBuiltInToStoreAndStorage(
      selectedProvider,
      nextConfigs,
      localBaseUrl,
      apiKeysDraft,
      providers,
      providerBaseUrl,
    );
  };

  const handleSelectProvider = (providerId: string) => {
    setActiveTab('providers');
    setActiveProviderId(providerId);
    setIsProviderDropdownOpen(false);
    setIsFormOpen(false);
    setFormError(null);
    syncToStoreAndStorage(providers, providerId, apiKeysDraft);
  };

  const handleSelectModel = (modelId: string) => {
    if (!activeProvider) return;
    const nextProviders = providers.map((p) =>
      p.id === activeProvider.id ? { ...p, model: modelId } : p,
    );
    setProviders(nextProviders);
    syncToStoreAndStorage(nextProviders, activeProvider.id, apiKeysDraft);
  };

  const handleSaveAndClose = () => {
    if (activeProvider) {
      syncToStoreAndStorage(providers, activeProvider.id, apiKeysDraft);
    } else {
      syncBuiltInToStoreAndStorage(
        selectedProvider,
        builtInConfigs,
        selectedProvider === 'local' ? providerBaseUrl : localBaseUrl,
        apiKeysDraft,
        providers,
        providerBaseUrl,
        selectedProvider === 'modal' ? providerBaseUrl : modalBaseUrl,
      );
    }
    onClose();
  };

  const supportsVision = activeProvider
    ? isVisionCapableModel(
        inferLegacyProviderIdFromCustom(activeProvider),
        activeProvider.model,
      )
    : isVisionCapableModel(selectedProvider, currentBuiltInConfig.model);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-[2px]"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) handleSaveAndClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="global-settings-title"
        data-testid="global-settings-modal"
        className="flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-gray-800 bg-gray-950 text-gray-100"
      >
        {/* Minimal Dark Header */}
        <div className="flex items-center justify-between border-b border-gray-800 px-4 py-3">
          <div className="flex items-center gap-2">
            <Settings className="h-4 w-4 text-gray-400" />
            <h2
              id="global-settings-title"
              className="text-sm font-semibold tracking-tight text-gray-100"
            >
              Global Settings
            </h2>
          </div>
          <button
            type="button"
            onClick={handleSaveAndClose}
            aria-label="Close Global Settings modal"
            data-testid="close-global-settings-btn"
            className="rounded-lg p-1 text-gray-400 transition-colors hover:bg-gray-800 hover:text-gray-200 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-gray-600 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Two-Pane Dark Configuration Body */}
        <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-gray-800 overflow-y-auto md:grid-cols-12 md:divide-x md:divide-y-0">
          {/* Left Pane: Built-in Provider Selector, Custom Providers & API Keys Tab */}
          <div className="flex flex-col justify-between gap-4 p-4 md:col-span-5">
            <div className="space-y-4">
              {/* Built-in AI Provider Dropdown (Cloud default + optional Local AI) */}
              <div
                data-testid="builtin-provider-section"
                className={`space-y-2.5 rounded-lg border p-3 transition-colors ${
                  !activeProvider && activeTab === 'providers'
                    ? 'border-gray-600 bg-gray-900/90'
                    : 'border-gray-800 bg-gray-900/40'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span
                    id="global-provider-label"
                    className="text-xs font-medium tracking-wide text-gray-400 uppercase"
                  >
                    Provider
                  </span>
                  {activeProvider && (
                    <button
                      type="button"
                      onClick={() =>
                        handleSelectBuiltInProvider(selectedProvider)
                      }
                      className="text-[10px] font-medium text-gray-400 underline-offset-2 hover:text-gray-200 hover:underline cursor-pointer"
                    >
                      Use Built-in
                    </button>
                  )}
                </div>

                {/* Grouped Dark-Mode Provider Dropdown */}
                <div ref={providerDropdownRef} className="relative">
                  <button
                    type="button"
                    id="global-provider-select"
                    data-testid="global-provider-select"
                    aria-labelledby="global-provider-label"
                    aria-haspopup="listbox"
                    aria-expanded={isProviderDropdownOpen}
                    onClick={() =>
                      setIsProviderDropdownOpen((prev) => !prev)
                    }
                    className="flex w-full items-center justify-between gap-2 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-2 text-left text-xs font-medium text-gray-100 transition-colors hover:border-gray-600 focus:border-gray-500 focus:outline-none cursor-pointer"
                  >
                    <span className="flex min-w-0 items-center gap-1.5">
                      <span className="truncate">
                        {builtInPreset.displayName}
                      </span>
                      {isUncensoredSuggested && (
                        <span className="shrink-0 rounded border border-emerald-800/70 bg-emerald-950/60 px-1.5 py-0.5 text-[9px] font-medium text-emerald-300">
                          Suggested
                        </span>
                      )}
                    </span>
                    <ChevronDown
                      className={`h-3.5 w-3.5 shrink-0 text-gray-400 transition-transform ${
                        isProviderDropdownOpen ? 'rotate-180' : ''
                      }`}
                    />
                  </button>

                  {isProviderDropdownOpen && (
                    <div
                      role="listbox"
                      aria-labelledby="global-provider-label"
                      data-testid="provider-dropdown-menu"
                      className="absolute left-0 right-0 top-full z-30 mt-1 max-h-64 overflow-y-auto rounded-lg border border-gray-700 bg-gray-950 py-1.5 shadow-xl"
                    >
                      {GLOBAL_SETTINGS_PROVIDER_GROUPS.map((group, groupIdx) => (
                        <div
                          key={group.id}
                          className={
                            groupIdx > 0
                              ? 'mt-1 border-t border-gray-800/90 pt-1.5'
                              : ''
                          }
                        >
                          <div className="flex items-center justify-between gap-2 px-2.5 py-1">
                            <span className="text-[10px] font-semibold tracking-wide text-gray-400 uppercase">
                              {group.label}
                            </span>
                            {group.badge && (
                              <span
                                data-testid="suggested-group-badge"
                                className="rounded border border-emerald-800/70 bg-emerald-950/60 px-1.5 py-0.5 text-[9px] font-medium text-emerald-300"
                              >
                                {group.badge}
                              </span>
                            )}
                          </div>
                          {group.providers.map((item) => {
                            const isCurrent =
                              !activeProvider && selectedProvider === item.id;
                            return (
                              <button
                                key={item.id}
                                type="button"
                                role="option"
                                aria-selected={isCurrent}
                                data-testid={`provider-option-${item.id}`}
                                onClick={() =>
                                  handleSelectBuiltInProvider(item.id)
                                }
                                className={`flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs transition-colors cursor-pointer ${
                                  isCurrent
                                    ? 'bg-gray-800 text-gray-100'
                                    : 'text-gray-300 hover:bg-gray-900 hover:text-gray-100'
                                }`}
                              >
                                <span className="truncate font-medium">
                                  {item.displayName}
                                </span>
                                {isCurrent && (
                                  <Check className="h-3.5 w-3.5 shrink-0 text-gray-200" />
                                )}
                              </button>
                            );
                          })}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Uncensored OSINT Helper Text */}
                <p
                  data-testid="uncensored-provider-helper"
                  className="text-[11px] leading-relaxed text-gray-400"
                >
                  {UNCENSORED_PROVIDER_HELPER_TEXT}
                </p>

                {selectedProvider === 'local' && (
                  <p
                    data-testid="local-ai-disclaimer"
                    className="rounded border border-gray-800 bg-gray-950/70 px-2 py-1.5 text-[10px] leading-relaxed text-gray-400"
                  >
                    {LOCAL_AI_DISCLAIMER}
                  </p>
                )}

                {/* Auto-filled Base URL Input */}
                <div>
                  <label
                    htmlFor={
                      selectedProvider === 'local'
                        ? 'local-base-url-input'
                        : selectedProvider === 'modal'
                          ? 'modal-base-url-input'
                          : 'provider-base-url-input'
                    }
                    className="mb-1 block text-[11px] font-medium text-gray-400"
                  >
                    Base URL
                  </label>
                  <input
                    id={
                      selectedProvider === 'local'
                        ? 'local-base-url-input'
                        : selectedProvider === 'modal'
                          ? 'modal-base-url-input'
                          : 'provider-base-url-input'
                    }
                    data-testid={
                      selectedProvider === 'local'
                        ? 'local-base-url-input'
                        : selectedProvider === 'modal'
                          ? 'modal-base-url-input'
                          : 'provider-base-url-input'
                    }
                    type="url"
                    value={providerBaseUrl}
                    onChange={(e) => {
                      const nextUrl = e.target.value;
                      setProviderBaseUrl(nextUrl);
                      if (selectedProvider === 'local') {
                        setLocalBaseUrl(nextUrl);
                      } else if (selectedProvider === 'modal') {
                        setModalBaseUrl(nextUrl);
                      }
                      setActiveProviderId(null);
                    }}
                    onBlur={() =>
                      syncBuiltInToStoreAndStorage(
                        selectedProvider,
                        builtInConfigs,
                        selectedProvider === 'local'
                          ? providerBaseUrl
                          : localBaseUrl,
                        apiKeysDraft,
                        providers,
                        providerBaseUrl,
                        selectedProvider === 'modal'
                          ? providerBaseUrl
                          : modalBaseUrl,
                      )
                    }
                    placeholder={
                      builtInPreset.baseUrlPlaceholder ||
                      builtInPreset.defaultBaseUrl
                    }
                    spellCheck={false}
                    className="w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-500 focus:outline-none"
                  />
                  {builtInPreset.helperLink && (
                    <a
                      href={builtInPreset.helperLink.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      data-testid="modal-deploy-guide-link"
                      className="mt-1.5 inline-flex items-center gap-1 text-[11px] text-gray-400 transition-colors hover:text-gray-200 hover:underline"
                    >
                      <span>{builtInPreset.helperLink.label}</span>
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  )}
                </div>

                {/* API Key Input (hidden when Local is selected; optional for Modal) */}
                {selectedProvider !== 'local' && (
                  <div>
                    <label
                      htmlFor="global-provider-api-key"
                      className="mb-1 block text-[11px] font-medium text-gray-400"
                    >
                      {selectedProvider === 'modal'
                        ? 'API Key (Optional)'
                        : 'API Key'}
                    </label>
                    <div className="relative flex items-center">
                      <input
                        id="global-provider-api-key"
                        data-testid="global-provider-api-key"
                        type={showBuiltInApiKey ? 'text' : 'password'}
                        value={currentBuiltInConfig.apiKey}
                        onChange={(e) =>
                          handleUpdateBuiltInField({ apiKey: e.target.value })
                        }
                        placeholder={builtInMeta.keyPlaceholder}
                        autoComplete="off"
                        spellCheck={false}
                        className="w-full rounded-md border border-gray-700 bg-gray-950 py-1.5 pl-2.5 pr-8 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowBuiltInApiKey((prev) => !prev)}
                        aria-label={
                          showBuiltInApiKey ? 'Hide API key' : 'Show API key'
                        }
                        className="absolute right-1.5 rounded p-1 text-gray-500 hover:text-gray-300 cursor-pointer"
                      >
                        {showBuiltInApiKey ? (
                          <EyeOff className="h-3.5 w-3.5" />
                        ) : (
                          <Eye className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  </div>
                )}
              </div>

              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium tracking-wide text-gray-500 uppercase">
                    Custom Providers
                  </span>
                  <button
                    type="button"
                    onClick={handleOpenAddForm}
                    data-testid="add-custom-provider-btn"
                    className="inline-flex items-center gap-1 rounded-md border border-gray-700 bg-gray-900 px-2 py-1 text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-800 hover:text-white cursor-pointer"
                  >
                    <Plus className="h-3 w-3" />
                    <span>Add Custom</span>
                  </button>
                </div>

              {/* Saved Custom Providers List */}
              {providers.length > 0 && (
                <div
                  data-testid="custom-providers-list"
                  className="space-y-1.5"
                >
                  {providers.map((provider) => {
                    const isSelected = provider.id === activeProviderId;
                    return (
                      <div
                        key={provider.id}
                        data-testid={`custom-provider-item-${provider.id}`}
                        className={`group flex items-center justify-between gap-2 rounded-lg border px-2.5 py-2 transition-colors ${
                          isSelected
                            ? 'border-gray-600 bg-gray-800/90 text-gray-100'
                            : 'border-gray-800 bg-gray-900/60 text-gray-300 hover:border-gray-700 hover:bg-gray-900'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => handleSelectProvider(provider.id)}
                          className="min-w-0 flex-1 text-left cursor-pointer"
                        >
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-xs font-medium">
                              {provider.name}
                            </span>
                            <span className="shrink-0 rounded border border-gray-700 bg-gray-950 px-1 py-0.5 text-[9px] font-medium text-gray-400 uppercase">
                              {provider.providerType === 'anthropic'
                                ? 'Anthropic'
                                : 'OpenAI'}
                            </span>
                          </div>
                          <p className="mt-0.5 truncate font-mono text-[10px] text-gray-500">
                            {provider.baseUrl}
                          </p>
                        </button>
                        <div className="flex shrink-0 items-center gap-0.5">
                          <button
                            type="button"
                            onClick={() => handleOpenEditForm(provider)}
                            aria-label={`Edit ${provider.name}`}
                            className="rounded p-1 text-gray-500 transition-colors hover:bg-gray-700/70 hover:text-gray-200 cursor-pointer"
                          >
                            <Pencil className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDeleteProvider(provider.id)}
                            aria-label={`Delete ${provider.name}`}
                            className="rounded p-1 text-gray-500 transition-colors hover:bg-gray-700/70 hover:text-gray-200 cursor-pointer"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Inline Add / Edit Custom Provider Form */}
              {isFormOpen && (
                <div
                  data-testid="custom-provider-form"
                  className="space-y-2.5 rounded-lg border border-gray-800 bg-gray-900/80 p-3"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-gray-300">
                      {formState.editingId
                        ? 'Edit Provider'
                        : 'Add Custom Provider'}
                    </span>
                    {providers.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setIsFormOpen(false);
                          setFormError(null);
                        }}
                        className="text-[11px] text-gray-500 hover:text-gray-300 cursor-pointer"
                      >
                        Cancel
                      </button>
                    )}
                  </div>

                  <div>
                    <label
                      htmlFor="custom-provider-name"
                      className="mb-1 block text-[11px] font-medium text-gray-400"
                    >
                      Provider Name
                    </label>
                    <input
                      id="custom-provider-name"
                      data-testid="custom-provider-name-input"
                      type="text"
                      value={formState.name}
                      onChange={(e) =>
                        setFormState((prev) => ({
                          ...prev,
                          name: e.target.value,
                        }))
                      }
                      placeholder="e.g., OpenRouter, Local Ollama"
                      className="w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-500 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="custom-provider-base-url"
                      className="mb-1 block text-[11px] font-medium text-gray-400"
                    >
                      Base URL
                    </label>
                    <input
                      id="custom-provider-base-url"
                      data-testid="custom-provider-baseurl-input"
                      type="url"
                      value={formState.baseUrl}
                      onChange={(e) =>
                        setFormState((prev) => ({
                          ...prev,
                          baseUrl: e.target.value,
                        }))
                      }
                      placeholder="https://openrouter.ai/api/v1"
                      spellCheck={false}
                      className="w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-500 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="custom-provider-api-key"
                      className="mb-1 block text-[11px] font-medium text-gray-400"
                    >
                      API Key
                    </label>
                    <div className="relative flex items-center">
                      <input
                        id="custom-provider-api-key"
                        data-testid="custom-provider-apikey-input"
                        type={showFormApiKey ? 'text' : 'password'}
                        value={formState.apiKey}
                        onChange={(e) =>
                          setFormState((prev) => ({
                            ...prev,
                            apiKey: e.target.value,
                          }))
                        }
                        placeholder="sk-... (optional for local Ollama)"
                        autoComplete="off"
                        spellCheck={false}
                        className="w-full rounded-md border border-gray-700 bg-gray-950 py-1.5 pl-2.5 pr-8 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowFormApiKey((prev) => !prev)}
                        aria-label={
                          showFormApiKey ? 'Hide API key' : 'Show API key'
                        }
                        className="absolute right-1.5 rounded p-1 text-gray-500 hover:text-gray-300 cursor-pointer"
                      >
                        {showFormApiKey ? (
                          <EyeOff className="h-3.5 w-3.5" />
                        ) : (
                          <Eye className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="custom-provider-type"
                      className="mb-1 block text-[11px] font-medium text-gray-400"
                    >
                      Provider Type
                    </label>
                    <select
                      id="custom-provider-type"
                      data-testid="custom-provider-type-select"
                      value={formState.providerType}
                      onChange={(e) =>
                        setFormState((prev) => ({
                          ...prev,
                          providerType: e.target.value as CustomProviderType,
                        }))
                      }
                      className="w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs text-gray-100 focus:border-gray-500 focus:outline-none"
                    >
                      <option value="openai">OpenAI-compatible</option>
                      <option value="anthropic">Anthropic</option>
                    </select>
                  </div>

                  {formError && (
                    <p
                      role="alert"
                      className="rounded border border-gray-700 bg-gray-950 px-2 py-1 text-[11px] text-gray-300"
                    >
                      {formError}
                    </p>
                  )}

                  <button
                    type="button"
                    data-testid="submit-custom-provider-btn"
                    onClick={handleSubmitProviderForm}
                    className="w-full rounded-md bg-gray-100 px-3 py-1.5 text-xs font-medium text-gray-950 transition-colors hover:bg-white cursor-pointer"
                  >
                    {formState.editingId ? 'Update Provider' : 'Save Provider'}
                  </button>
                </div>
              )}
              </div>
            </div>

            {/* API Keys Tab Selector (below Providers) */}
            <div className="border-t border-gray-800 pt-3 space-y-1.5">
              <span className="block text-[10px] font-medium tracking-wide text-gray-500 uppercase">
                OSINT Credentials
              </span>
              <button
                type="button"
                onClick={() => setActiveTab('apiKeys')}
                data-testid="settings-tab-api-keys"
                className={`flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-left text-xs font-medium transition-colors cursor-pointer ${
                  activeTab === 'apiKeys'
                    ? 'border-gray-600 bg-gray-800/90 text-gray-100'
                    : 'border-gray-800 bg-gray-900/60 text-gray-300 hover:border-gray-700 hover:bg-gray-900'
                }`}
              >
                <span className="inline-flex items-center gap-2">
                  <KeyRound className="h-3.5 w-3.5 text-gray-400" />
                  <span>API Keys</span>
                </span>
                <span className="rounded border border-gray-700 bg-gray-950 px-1.5 py-0.5 font-mono text-[10px] text-gray-400">
                  {configuredKeyCount}/7
                </span>
              </button>
            </div>
          </div>

          {/* Right Pane: API Keys OR Searchable Model Selection */}
          <div className="flex min-h-[320px] flex-col gap-3 p-4 md:col-span-7">
            {activeTab === 'apiKeys' ? (
              <div data-testid="api-keys-panel" className="space-y-4">
                <div className="space-y-1">
                  <span className="block text-xs font-medium tracking-wide text-gray-400 uppercase">
                    API Keys
                  </span>
                  <p className="text-[11px] text-gray-500">
                    Stored locally in your browser and sent directly in request
                    headers. Overrides server <code className="font-mono text-gray-400">.env</code> keys when set.
                  </p>
                </div>

                <div className="space-y-3">
                  {(
                    [
                      {
                        field: 'shodanApiKey',
                        id: 'global-shodan-key-input',
                        testId: 'global-shodan-key-input',
                        label: 'Shodan API Key',
                        placeholder: 'SHODAN_API_KEY',
                        hint: 'Used by Shodan Intel Node (header: x-shodan-key)',
                      },
                      {
                        field: 'virusTotalKey',
                        id: 'global-vt-key-input',
                        testId: 'global-vt-key-input',
                        label: 'VirusTotal API Key',
                        placeholder: 'VIRUSTOTAL_API_KEY',
                        hint: 'Used by VT Passive DNS & Reputation Node (header: x-vt-key)',
                      },
                      {
                        field: 'intelXKey',
                        id: 'global-intelx-key-input',
                        testId: 'global-intelx-key-input',
                        label: 'IntelX API Key',
                        placeholder: 'INTELX_API_KEY',
                        hint: 'Used for Intelligence X lookups (header: x-intelx-key)',
                      },
                      {
                        field: 'githubToken',
                        id: 'global-github-token-input',
                        testId: 'global-github-token-input',
                        label: 'GitHub Token',
                        placeholder: 'ghp_... (GITHUB_TOKEN)',
                        hint: 'Used by Code Recon Node for code search & higher rate limits (header: x-github-token)',
                      },
                      {
                        field: 'telegramApiId',
                        id: 'global-telegram-api-id-input',
                        testId: 'global-telegram-api-id-input',
                        label: 'Telegram API ID',
                        placeholder: '12345678 (my.telegram.org)',
                        hint: 'Used by Telegram Global Search Node (header: x-telegram-api-id)',
                      },
                      {
                        field: 'telegramApiHash',
                        id: 'global-telegram-api-hash-input',
                        testId: 'global-telegram-api-hash-input',
                        label: 'Telegram API Hash',
                        placeholder: '32-char hex api_hash',
                        hint: 'Used by Telegram Global Search Node (header: x-telegram-api-hash)',
                      },
                      {
                        field: 'telegramSession',
                        id: 'global-telegram-session-input',
                        testId: 'global-telegram-session-input',
                        label: 'Telegram StringSession',
                        placeholder: 'GramJS StringSession...',
                        hint: 'MTProto user StringSession for Global Telegram Search (header: x-telegram-session)',
                      },
                    ] as const
                  ).map((item) => {
                    const isVisible = visibleKeys[item.field];
                    return (
                      <div key={item.field} className="space-y-1">
                        <label
                          htmlFor={item.id}
                          className="block text-[11px] font-medium text-gray-300"
                        >
                          {item.label}
                        </label>
                        <div className="relative flex items-center">
                          <KeyRound className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-gray-500" />
                          <input
                            id={item.id}
                            data-testid={item.testId}
                            type={isVisible ? 'text' : 'password'}
                            value={apiKeysDraft[item.field]}
                            onChange={(e) =>
                              setApiKeysDraft((prev) => ({
                                ...prev,
                                [item.field]: e.target.value,
                              }))
                            }
                            placeholder={item.placeholder}
                            autoComplete="off"
                            spellCheck={false}
                            className="w-full rounded-md border border-gray-800 bg-gray-900 py-1.5 pl-8 pr-8 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-600 focus:outline-none"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              setVisibleKeys((prev) => ({
                                ...prev,
                                [item.field]: !prev[item.field],
                              }))
                            }
                            aria-label={
                              isVisible
                                ? `Hide ${item.label}`
                                : `Show ${item.label}`
                            }
                            className="absolute right-1.5 rounded p-1 text-gray-500 hover:text-gray-300 cursor-pointer"
                          >
                            {isVisible ? (
                              <EyeOff className="h-3.5 w-3.5" />
                            ) : (
                              <Eye className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                        <p className="text-[10px] text-gray-500">{item.hint}</p>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              <>
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <span className="block text-xs font-medium tracking-wide text-gray-400 uppercase">
                  {activeProvider
                    ? 'Models'
                    : isLocalSelected
                      ? 'Local Models'
                      : isModalSelected
                        ? 'Modal Serverless Models'
                        : `${builtInPreset.displayName} Models`}
                </span>
                {activeProvider ? (
                  <p className="truncate font-mono text-[11px] text-gray-500">
                    {activeProvider.name} · {activeProvider.baseUrl}
                  </p>
                ) : (
                  <p className="truncate font-mono text-[11px] text-gray-500">
                    {providerBaseUrl ||
                      builtInPreset.defaultBaseUrl ||
                      builtInPreset.baseUrlPlaceholder}
                  </p>
                )}
              </div>
              {activeProvider ? (
                <button
                  type="button"
                  onClick={() => void loadModelsForProvider(activeProvider)}
                  disabled={isFetchingModels}
                  data-testid="refresh-models-btn"
                  aria-label="Refresh models list"
                  className="inline-flex shrink-0 items-center gap-1 rounded-md border border-gray-800 bg-gray-900 px-2 py-1 text-[11px] font-medium text-gray-300 transition-colors hover:border-gray-700 hover:bg-gray-800 hover:text-gray-100 disabled:opacity-50 cursor-pointer"
                >
                  <RefreshCw
                    className={`h-3 w-3 ${isFetchingModels ? 'animate-spin' : ''}`}
                  />
                  <span>Refresh</span>
                </button>
              ) : isLocalSelected ? (
                <button
                  type="button"
                  onClick={() => void handleFetchLocalModels()}
                  disabled={isFetchingLocalModels}
                  data-testid="fetch-local-models-btn"
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-[11px] font-medium text-gray-100 transition-colors hover:border-gray-600 hover:bg-gray-800 disabled:opacity-50 cursor-pointer"
                >
                  <RefreshCw
                    className={`h-3 w-3 ${isFetchingLocalModels ? 'animate-spin' : ''}`}
                  />
                  <span>
                    {isFetchingLocalModels ? 'Fetching...' : 'Fetch Local Models'}
                  </span>
                </button>
              ) : isModalSelected ? (
                <button
                  type="button"
                  onClick={() => void handleFetchModalModels()}
                  disabled={isFetchingModalModels}
                  data-testid="fetch-modal-models-btn"
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-[11px] font-medium text-gray-100 transition-colors hover:border-gray-600 hover:bg-gray-800 disabled:opacity-50 cursor-pointer"
                >
                  <RefreshCw
                    className={`h-3 w-3 ${isFetchingModalModels ? 'animate-spin' : ''}`}
                  />
                  <span>
                    {isFetchingModalModels ? 'Fetching...' : 'Fetch Models'}
                  </span>
                </button>
              ) : null}
            </div>

            {!activeProvider ? (
              isLocalSelected ? (
                <div
                  data-testid="local-models-panel"
                  className="flex flex-1 flex-col gap-3"
                >
                  <div>
                    <label
                      htmlFor="local-model-select"
                      className="mb-1 block text-[11px] font-medium text-gray-400"
                    >
                      Installed Local Model
                    </label>
                    <select
                      id="local-model-select"
                      data-testid="local-model-select"
                      value={currentBuiltInConfig.model}
                      onChange={(e) =>
                        handleUpdateBuiltInField({ model: e.target.value })
                      }
                      className="w-full rounded-md border border-gray-800 bg-gray-900 px-2.5 py-2 font-mono text-xs text-gray-100 focus:border-gray-600 focus:outline-none"
                    >
                      {localModels.length === 0 ? (
                        <option value={currentBuiltInConfig.model || 'llama3.2'}>
                          {currentBuiltInConfig.model || 'llama3.2'} (click Fetch Local Models)
                        </option>
                      ) : (
                        <>
                          {currentBuiltInConfig.model &&
                            !localModels.some(
                              (m) => m.id === currentBuiltInConfig.model,
                            ) && (
                              <option value={currentBuiltInConfig.model}>
                                {currentBuiltInConfig.model} (manual)
                              </option>
                            )}
                          {localModels.map((model) => (
                            <option key={model.id} value={model.id}>
                              {model.name}
                            </option>
                          ))}
                        </>
                      )}
                    </select>
                  </div>

                  {localStatusNote && (
                    <p
                      data-testid="local-status-note"
                      className="rounded-md border border-emerald-900/70 bg-emerald-950/30 px-2.5 py-1.5 text-[11px] text-emerald-300"
                    >
                      {localStatusNote}
                    </p>
                  )}

                  {localModelsError && (
                    <p
                      role="alert"
                      data-testid="local-models-error"
                      className="rounded-md border border-red-900/70 bg-red-950/30 px-2.5 py-1.5 text-[11px] text-red-300"
                    >
                      {localModelsError}
                    </p>
                  )}

                  {localModels.length > 0 ? (
                    <div className="min-h-[140px] max-h-52 flex-1 overflow-y-auto rounded-lg border border-gray-800 bg-gray-900/50">
                      <ul className="divide-y divide-gray-800/80">
                        {localModels.map((model) => {
                          const isSelected =
                            currentBuiltInConfig.model === model.id;
                          return (
                            <li key={model.id}>
                              <button
                                type="button"
                                onClick={() =>
                                  handleUpdateBuiltInField({ model: model.id })
                                }
                                data-testid={`local-model-option-${model.id}`}
                                className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors cursor-pointer ${
                                  isSelected
                                    ? 'bg-gray-800 text-gray-100'
                                    : 'text-gray-300 hover:bg-gray-800/50 hover:text-gray-100'
                                }`}
                              >
                                <span className="truncate font-mono text-xs">
                                  {model.name}
                                </span>
                                {isSelected && (
                                  <Check className="h-3.5 w-3.5 shrink-0 text-gray-200" />
                                )}
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ) : (
                    <div className="flex flex-1 flex-col items-center justify-center rounded-lg border border-dashed border-gray-800 bg-gray-900/40 p-5 text-center">
                      <Server className="mb-2 h-5 w-5 text-gray-600" />
                      <p className="text-xs font-medium text-gray-300">
                        Optional Local Inference
                      </p>
                      <p className="mt-1 max-w-xs text-[11px] text-gray-500">
                        Click <span className="text-gray-300">Fetch Local Models</span>{' '}
                        to query <code className="font-mono text-gray-400">http://localhost:11434/api/tags</code>{' '}
                        or type an Ollama / LM Studio model name below.
                      </p>
                    </div>
                  )}

                  <div>
                    <label
                      htmlFor="global-model-custom"
                      className="mb-1 block text-[11px] font-medium text-gray-500"
                    >
                      Selected Model ID
                    </label>
                    <input
                      id="global-model-custom"
                      data-testid="global-model-custom-input"
                      type="text"
                      value={currentBuiltInConfig.model}
                      onChange={(e) =>
                        handleUpdateBuiltInField({ model: e.target.value })
                      }
                      placeholder="e.g., llama3.2, qwen2.5:14b, llava"
                      spellCheck={false}
                      className="w-full rounded-md border border-gray-800 bg-gray-900 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-600 focus:outline-none"
                    />
                  </div>
                </div>
              ) : isModalSelected ? (
                <div
                  data-testid="modal-models-panel"
                  className="flex flex-1 flex-col gap-3"
                >
                  {modalModelsError && (
                    <p
                      role="alert"
                      data-testid="modal-models-error"
                      className="rounded-md border border-red-900/70 bg-red-950/30 px-2.5 py-1.5 text-[11px] text-red-300"
                    >
                      {modalModelsError}
                    </p>
                  )}

                  {modalModels.length > 0 ? (
                    <div className="min-h-[140px] max-h-52 flex-1 overflow-y-auto rounded-lg border border-gray-800 bg-gray-900/50">
                      <ul className="divide-y divide-gray-800/80">
                        {modalModels.map((model) => {
                          const isSelected =
                            currentBuiltInConfig.model === model.id;
                          return (
                            <li key={model.id}>
                              <button
                                type="button"
                                onClick={() =>
                                  handleUpdateBuiltInField({ model: model.id })
                                }
                                data-testid={`modal-model-option-${model.id}`}
                                className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors cursor-pointer ${
                                  isSelected
                                    ? 'bg-gray-800 text-gray-100'
                                    : 'text-gray-300 hover:bg-gray-800/50 hover:text-gray-100'
                                }`}
                              >
                                <span className="truncate font-mono text-xs">
                                  {model.name}
                                </span>
                                {isSelected && (
                                  <Check className="h-3.5 w-3.5 shrink-0 text-gray-200" />
                                )}
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ) : (
                    <div className="flex flex-1 flex-col items-center justify-center rounded-lg border border-dashed border-gray-800 bg-gray-900/40 p-5 text-center">
                      <Server className="mb-2 h-5 w-5 text-gray-600" />
                      <p className="text-xs font-medium text-gray-300">
                        Self-Hosted Modal Serverless GPU
                      </p>
                      <p className="mt-1 max-w-xs text-[11px] text-gray-500">
                        Paste your Modal vLLM OpenAI-compatible URL on the left,
                        optionally add a Bearer token, and enter your deployed
                        model ID below. Requests allow a{' '}
                        <span className="text-gray-300">60s timeout</span> for
                        serverless GPU cold starts.
                      </p>
                    </div>
                  )}

                  <div>
                    <label
                      htmlFor="global-model-custom"
                      className="mb-1 block text-[11px] font-medium text-gray-500"
                    >
                      Deployed Model ID
                    </label>
                    <input
                      id="global-model-custom"
                      data-testid="global-model-custom-input"
                      type="text"
                      value={currentBuiltInConfig.model}
                      onChange={(e) =>
                        handleUpdateBuiltInField({ model: e.target.value })
                      }
                      placeholder={builtInMeta.defaultModel}
                      spellCheck={false}
                      className="w-full rounded-md border border-gray-800 bg-gray-900 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-600 focus:outline-none"
                    />
                  </div>
                </div>
              ) : (
                <div
                  data-testid="cloud-models-panel"
                  className="flex flex-1 flex-col gap-3"
                >
                  <div>
                    <label
                      htmlFor="cloud-model-select"
                      className="mb-1 block text-[11px] font-medium text-gray-400"
                    >
                      Suggested Models
                    </label>
                    <select
                      id="cloud-model-select"
                      data-testid="cloud-model-select"
                      value={
                        builtInPreset.suggestedModels.some(
                          (m) => m.id === currentBuiltInConfig.model,
                        )
                          ? currentBuiltInConfig.model
                          : '__custom__'
                      }
                      onChange={(e) => {
                        if (e.target.value !== '__custom__') {
                          handleUpdateBuiltInField({ model: e.target.value });
                        }
                      }}
                      className="w-full rounded-md border border-gray-800 bg-gray-900 px-2.5 py-2 font-mono text-xs text-gray-100 focus:border-gray-600 focus:outline-none"
                    >
                      {builtInPreset.suggestedModels.map((modelOption) => (
                        <option key={modelOption.id} value={modelOption.id}>
                          {modelOption.hint
                            ? `${modelOption.label} (${modelOption.hint})`
                            : modelOption.label}
                        </option>
                      ))}
                      {!builtInPreset.suggestedModels.some(
                        (m) => m.id === currentBuiltInConfig.model,
                      ) && <option value="__custom__">Custom Model ID</option>}
                    </select>
                  </div>

                  {builtInPreset.suggestedModels.length > 0 && (
                    <div
                      data-testid="suggested-models-list"
                      className="overflow-hidden rounded-lg border border-gray-800 bg-gray-900/50"
                    >
                      <ul className="divide-y divide-gray-800/80">
                        {builtInPreset.suggestedModels.map((modelOption) => {
                          const isSelected =
                            currentBuiltInConfig.model === modelOption.id;
                          return (
                            <li key={modelOption.id}>
                              <button
                                type="button"
                                onClick={() =>
                                  handleUpdateBuiltInField({
                                    model: modelOption.id,
                                  })
                                }
                                data-testid={`suggested-model-${modelOption.id}`}
                                className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors cursor-pointer ${
                                  isSelected
                                    ? 'bg-gray-800 text-gray-100'
                                    : 'text-gray-300 hover:bg-gray-800/50 hover:text-gray-100'
                                }`}
                              >
                                <div className="min-w-0 flex-1">
                                  <p className="truncate font-mono text-xs">
                                    {modelOption.label}
                                  </p>
                                  {modelOption.hint && (
                                    <p className="mt-0.5 text-[10px] text-gray-500">
                                      {modelOption.hint}
                                    </p>
                                  )}
                                </div>
                                {isSelected && (
                                  <Check className="h-3.5 w-3.5 shrink-0 text-gray-200" />
                                )}
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  )}

                  <div>
                    <label
                      htmlFor="global-model-custom"
                      className="mb-1 block text-[11px] font-medium text-gray-500"
                    >
                      Selected Model ID
                    </label>
                    <input
                      id="global-model-custom"
                      data-testid="global-model-custom-input"
                      type="text"
                      value={currentBuiltInConfig.model}
                      onChange={(e) =>
                        handleUpdateBuiltInField({ model: e.target.value })
                      }
                      placeholder={
                        builtInPreset.suggestedModels[0]?.id ||
                        builtInMeta.defaultModel
                      }
                      spellCheck={false}
                      className="w-full rounded-md border border-gray-800 bg-gray-900 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-600 focus:outline-none"
                    />
                  </div>

                  <p className="text-[11px] text-gray-500">
                    Leave the API Key blank to fall back to{' '}
                    <code className="font-mono text-gray-400">
                      {builtInMeta.envVarName}
                    </code>{' '}
                    in your server <code className="font-mono text-gray-400">.env</code>.
                  </p>

                  {!supportsVision && currentBuiltInConfig.model.trim() && (
                    <p
                      role="alert"
                      data-testid="non-vision-model-warning"
                      className="rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-[11px] leading-relaxed text-gray-300"
                    >
                      {NON_VISION_MODEL_WARNING}
                    </p>
                  )}
                </div>
              )
            ) : (
              <>
                {/* Search Bar */}
                <div className="relative flex items-center">
                  <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-gray-500" />
                  <input
                    type="search"
                    data-testid="model-search-input"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search models by name or ID..."
                    aria-label="Search available models"
                    className="w-full rounded-lg border border-gray-800 bg-gray-900 py-2 pl-8 pr-3 text-xs text-gray-100 placeholder:text-gray-500 focus:border-gray-600 focus:outline-none"
                  />
                </div>

                {/* Searchable Model List */}
                <div
                  data-testid="models-list-container"
                  className="min-h-[200px] max-h-64 flex-1 overflow-y-auto rounded-lg border border-gray-800 bg-gray-900/50"
                >
                  {isFetchingModels ? (
                    <div className="flex h-48 items-center justify-center gap-2 text-xs text-gray-400">
                      <Loader2 className="h-4 w-4 animate-spin text-gray-500" />
                      <span>Fetching available models...</span>
                    </div>
                  ) : modelsError ? (
                    <div className="flex h-48 flex-col items-center justify-center gap-2 p-4 text-center">
                      <p className="max-w-xs text-xs text-gray-400">
                        {modelsError}
                      </p>
                      <button
                        type="button"
                        onClick={() =>
                          void loadModelsForProvider(activeProvider)
                        }
                        className="rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1 text-[11px] font-medium text-gray-200 hover:bg-gray-800 cursor-pointer"
                      >
                        Retry
                      </button>
                    </div>
                  ) : filteredModels.length === 0 ? (
                    <div className="flex h-48 items-center justify-center p-4 text-center text-xs text-gray-500">
                      {availableModels.length === 0
                        ? 'No models returned by this endpoint.'
                        : 'No models match your search.'}
                    </div>
                  ) : (
                    <ul className="divide-y divide-gray-800/80">
                      {filteredModels.map((model) => {
                        const isSelected = activeProvider.model === model.id;
                        return (
                          <li key={model.id}>
                            <button
                              type="button"
                              onClick={() => handleSelectModel(model.id)}
                              data-testid={`model-option-${model.id}`}
                              className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors cursor-pointer ${
                                isSelected
                                  ? 'bg-gray-800 text-gray-100'
                                  : 'text-gray-300 hover:bg-gray-800/50 hover:text-gray-100'
                              }`}
                            >
                              <div className="min-w-0 flex-1">
                                <p className="truncate text-xs font-medium">
                                  {model.name}
                                </p>
                                {model.name !== model.id && (
                                  <p className="truncate font-mono text-[10px] text-gray-500">
                                    {model.id}
                                  </p>
                                )}
                              </div>
                              {isSelected && (
                                <Check className="h-3.5 w-3.5 shrink-0 text-gray-200" />
                              )}
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>

                {/* Manual Model ID Input */}
                <div>
                  <label
                    htmlFor="global-model-custom"
                    className="mb-1 block text-[11px] font-medium text-gray-500"
                  >
                    Selected Model ID
                  </label>
                  <input
                    id="global-model-custom"
                    data-testid="global-model-custom-input"
                    type="text"
                    value={activeProvider.model}
                    onChange={(e) => handleSelectModel(e.target.value)}
                    placeholder="Select from list or type model ID..."
                    spellCheck={false}
                    className="w-full rounded-md border border-gray-800 bg-gray-900 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-gray-600 focus:outline-none"
                  />
                </div>

                {!supportsVision && activeProvider.model.trim() && (
                  <p
                    role="alert"
                    data-testid="non-vision-model-warning"
                    className="rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-[11px] leading-relaxed text-gray-300"
                  >
                    {NON_VISION_MODEL_WARNING}
                  </p>
                )}
              </>
            )}
              </>
            )}
          </div>
        </div>

        {/* Minimal Dark Footer */}
        <div className="flex items-center justify-between gap-3 border-t border-gray-800 bg-gray-900/60 px-4 py-2.5">
          <span
            data-testid="global-settings-summary"
            className="truncate font-mono text-[11px] text-gray-400"
          >
            {activeProvider
              ? `${activeProvider.name} · ${activeProvider.model || 'No model selected'}`
              : `${builtInPreset.displayName} · ${currentBuiltInConfig.model || builtInMeta.defaultModel}`}
          </span>
          <button
            type="button"
            data-testid="save-global-settings-btn"
            onClick={handleSaveAndClose}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-gray-100 px-3.5 py-1.5 text-xs font-medium text-gray-950 transition-colors hover:bg-white focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-gray-400 cursor-pointer"
          >
            <Check className="h-3.5 w-3.5" />
            <span>Save Settings</span>
          </button>
        </div>
      </div>
    </div>
  );
}

export function GlobalSettingsModal({
  isOpen,
  onClose,
}: GlobalSettingsModalProps) {
  if (!isOpen) return null;
  return <GlobalSettingsDialogContent onClose={onClose} />;
}
