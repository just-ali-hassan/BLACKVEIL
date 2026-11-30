import type { AgentSecretStatus } from "@blackveil/shared";
import type { SecretRedactionFilter } from "../redaction/filter.js";
import type { ParsedSecretRef, SecretResolver, SecretStoreReader } from "./types.js";

const CRED_PREFIX = "cred://blackveil/";
const ENV_REF_REGEX = /^\$\{([A-Z0-9_]+)\}$/;
const CRED_KEY_REGEX = /^[a-zA-Z0-9._-]+$/;

/**
 * Parses a validated `secret_ref` (`cred://blackveil/<key>` or `${ENV_VAR}`).
 * Never accepts literal secrets.
 */
export function parseSecretRef(secretRef: string): ParsedSecretRef {
  if (secretRef.startsWith(CRED_PREFIX)) {
    const key = secretRef.slice(CRED_PREFIX.length);
    if (!CRED_KEY_REGEX.test(key)) {
      throw new Error(`Invalid credential key name in secret_ref: ${secretRef}`);
    }
    return { kind: "cred", key };
  }

  const envMatch = ENV_REF_REGEX.exec(secretRef);
  if (envMatch?.[1]) {
    return { kind: "env", envVar: envMatch[1] };
  }

  throw new Error(
    `Invalid secret_ref '${secretRef}': expected 'cred://blackveil/<key>' or '\${ENV_VAR}'`,
  );
}

export interface EnvAndStoreSecretResolverOptions {
  readonly store?: SecretStoreReader | null;
  readonly getStore?: () => SecretStoreReader | null;
  readonly env?: NodeJS.ProcessEnv;
  readonly redactor: SecretRedactionFilter;
}

/**
 * On-demand secret resolver reading strictly from `SecretStoreBackend` (`cred://blackveil/<key>`)
 * or `process.env` (`${ENV_VAR}`), registering resolved secrets with `SecretRedactionFilter`
 * immediately so echoed values are deterministically redacted across all sinks.
 */
export class EnvAndStoreSecretResolver implements SecretResolver {
  private readonly getStoreFn: () => SecretStoreReader | null;
  private readonly env: NodeJS.ProcessEnv;
  private readonly redactor: SecretRedactionFilter;

  constructor(options: EnvAndStoreSecretResolverOptions) {
    this.getStoreFn = options.getStore ?? (() => options.store ?? null);
    this.env = options.env ?? process.env;
    this.redactor = options.redactor;
  }

  async resolveSecretRef(secretRef: string): Promise<string | null> {
    const parsed = parseSecretRef(secretRef);

    if (parsed.kind === "env") {
      const val = this.env[parsed.envVar];
      if (typeof val !== "string" || val.length === 0) {
        return null;
      }
      this.redactor.registerSecret(val, `env:${parsed.envVar}`);
      return val;
    }

    const store = this.getStoreFn();
    if (!store) {
      return null;
    }

    const res = await store.get(parsed.key);
    if (!res.found || typeof res.value !== "string" || res.value.length === 0) {
      return null;
    }
    this.redactor.registerSecret(res.value, `cred:${parsed.key}`);
    return res.value;
  }

  async hasSecretRef(secretRef: string): Promise<AgentSecretStatus> {
    const parsed = parseSecretRef(secretRef);

    if (parsed.kind === "env") {
      const val = this.env[parsed.envVar];
      return typeof val === "string" && val.length > 0 ? "configured" : "missing";
    }

    const store = this.getStoreFn();
    if (!store) {
      return "unavailable";
    }

    try {
      if (typeof store.listKeys === "function") {
        const listed = await store.listKeys();
        return listed.keys.includes(parsed.key) ? "configured" : "missing";
      }
      const res = await store.get(parsed.key);
      if (res.found && typeof res.value === "string" && res.value.length > 0) {
        this.redactor.registerSecret(res.value, `cred:${parsed.key}`);
        return "configured";
      }
      return "missing";
    } catch {
      return "unavailable";
    }
  }
}
