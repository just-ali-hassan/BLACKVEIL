export type EmbeddingProviderName = "ollama" | "onnx" | "none";

export type EmbeddingProviderStatus = "ready" | "unavailable" | "degraded";

export interface EmbeddingProviderHealth {
  readonly status: EmbeddingProviderStatus;
  readonly provider: EmbeddingProviderName;
  readonly modelId: string;
  readonly dimensions: number | null;
  readonly reason: string | null;
  readonly latencyMs: number;
}

export interface EmbeddingProvider {
  readonly providerName: EmbeddingProviderName;
  readonly modelId: string;
  readonly dimensions: number | null;
  embedBatch(texts: string[], signal?: AbortSignal): Promise<Float32Array[]>;
  healthCheck(signal?: AbortSignal): Promise<EmbeddingProviderHealth>;
  dispose?: () => Promise<void> | void;
}
