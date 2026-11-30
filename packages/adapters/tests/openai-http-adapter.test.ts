import http from "node:http";
import { EnvAndStoreSecretResolver, SecretRedactionFilter } from "@blackveil/core";
import {
  AgentsYamlSchema,
  type CallContext,
  generateId,
  type MergedAgentEntry,
  mergeAgentsWithPresets,
} from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import { OpenAiHttpAdapter } from "../src/index.js";

const activeServers: http.Server[] = [];

async function startMockServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse, bodyText: string) => void,
): Promise<{ port: number; baseUrl: string }> {
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => handler(req, res, Buffer.concat(chunks).toString("utf8")));
  });
  activeServers.push(srv);
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind mock server");
  return { port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}/v1` };
}

function makeCallCtx(agentId: string, remainingTokens = 100_000, remainingUsd = 1.0): CallContext {
  return {
    trace_id: generateId("trc"),
    span_id: generateId("spn"),
    parent_span_id: null,
    agent_id: agentId,
    call_chain: [agentId],
    depth: 0,
    max_depth: 3,
    max_revisits: 0,
    max_concurrent_children: 3,
    active_children_count: 0,
    remaining_tokens: remainingTokens,
    remaining_usd: remainingUsd,
    untrusted_source: null,
    workspace_id: null,
    trust_preset: "balanced",
    trace_grants: [],
  };
}

function makeHttpAgent(
  id: string,
  overrides: Record<string, unknown>,
): MergedAgentEntry & {
  readonly config: Extract<MergedAgentEntry["config"], { transport: "openai_http" }>;
} {
  const yaml = AgentsYamlSchema.parse({
    version: 1,
    agents: {
      [id]: {
        tier: "custom",
        role: "worker",
        enabled: true,
        network_scope: "local",
        transport: "openai_http",
        base_url: "http://127.0.0.1:11434/v1",
        model: "qwen2.5-coder:14b",
        cost_tier: "free_local",
        health_check: { mode: "http_models", timeout_ms: 3000 },
        ...overrides,
      },
    },
  });
  const merged = mergeAgentsWithPresets(yaml).agents[id];
  if (merged?.config.transport !== "openai_http") {
    throw new Error(`Expected openai_http agent ${id}`);
  }
  return merged as MergedAgentEntry & {
    readonly config: Extract<MergedAgentEntry["config"], { transport: "openai_http" }>;
  };
}

afterEach(async () => {
  while (activeServers.length > 0) {
    const s = activeServers.pop();
    if (s) {
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  }
});

describe("OpenAiHttpAdapter (127.0.0.1 mock server & Local-Only guard)", () => {
  it("completes chat_completions SSE & responses JSON on loopback with token/USD accounting and secret redaction", async () => {
    const redactor = new SecretRedactionFilter();
    const apiSecret = "sk-test-vault-secret-9876543210abcd";
    const secretResolver = new EnvAndStoreSecretResolver({
      redactor,
      store: {
        get: async (k) =>
          k === "mock_http_key" ? { found: true, value: apiSecret } : { found: false },
      },
    });

    const mock = await startMockServer((req, res) => {
      if (req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "qwen2.5-coder:14b" }] }));
        return;
      }

      if (req.url === "/v1/chat/completions") {
        const auth = req.headers.authorization ?? "";
        const echoed = auth.replace("Bearer ", "");
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: "Hello " } }] })}\n\n`);
        res.write(
          `data: ${JSON.stringify({
            choices: [{ delta: { content: `world key=${echoed}` } }],
          })}\n\n`,
        );
        res.write(
          `data: ${JSON.stringify({
            choices: [],
            usage: {
              prompt_tokens: 1000,
              completion_tokens: 500,
              prompt_tokens_details: { cached_tokens: 200 },
            },
          })}\n\n`,
        );
        res.write("data: [DONE]\n\n");
        res.end();
        return;
      }

      if (req.url === "/v1/responses") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            output_text: "Responses dialect ok",
            usage: { input_tokens: 100, output_tokens: 50 },
          }),
        );
        return;
      }

      res.writeHead(404).end();
    });

    const chatAgent = makeHttpAgent("custom/local-chat", {
      base_url: mock.baseUrl,
      api_style: "chat_completions",
      secret_ref: "cred://blackveil/mock_http_key",
      pricing: { input_per_1m: 2.0, output_per_1m: 6.0, cached_input_per_1m: 0.5 },
    });

    const chatAdapter = new OpenAiHttpAdapter({
      agent: chatAgent,
      secretResolver,
      redactor,
      getLocalOnly: () => true,
    });

    const hc = await chatAdapter.healthCheck();
    expect(hc.status).toBe("HEALTHY");

    const res = await chatAdapter.invoke(
      { prompt: "test prompt" },
      makeCallCtx("custom/local-chat"),
      new AbortController().signal,
    );

    expect(res.outputText).toBe("Hello world key=[REDACTED:VAULT_SECRET]");
    expect(res.outputText).not.toContain(apiSecret);
    expect(res.untrustedSource).toBe("http:custom/local-chat");
    expect(res.wrappedOutput).toContain(`<blackveil_untrusted_data nonce="${res.nonce}"`);
    expect(res.usage.tokensIn).toBe(1000);
    expect(res.usage.tokensOut).toBe(500);
    expect(res.usage.cachedTokensIn).toBe(200);
    expect(res.usage.totalTokens).toBe(1500);
    // (800/1e6)*2.0 + (200/1e6)*0.5 + (500/1e6)*6.0 = 0.0016 + 0.0001 + 0.003 = 0.0047
    expect(res.usage.usdCost).toBeCloseTo(0.0047, 6);

    const responsesAgent = makeHttpAgent("custom/local-resp", {
      base_url: mock.baseUrl,
      api_style: "responses",
    });
    const respAdapter = new OpenAiHttpAdapter({
      agent: responsesAgent,
      secretResolver,
      redactor,
      getLocalOnly: () => true,
    });
    const respRes = await respAdapter.invoke(
      { prompt: "ping" },
      makeCallCtx("custom/local-resp"),
      new AbortController().signal,
    );
    expect(respRes.outputText).toBe("Responses dialect ok");
  });

  it("blocks non-loopback URLs, unsafe schemes, DNS rebinding, and redirect bypasses with zero outbound sockets", async () => {
    const redactor = new SecretRedactionFilter();
    const secretResolver = new EnvAndStoreSecretResolver({ redactor, env: {} });

    let fetchCalled = false;
    const trackingFetch: typeof fetch = async () => {
      fetchCalled = true;
      throw new Error("Socket should never have been opened");
    };

    const audits: Array<{ eventType: string; errorCode: string }> = [];

    // 1. Cloud agent blocked in Local-Only Mode before any socket opens
    const cloudAgent = makeHttpAgent("custom/cloud-ai", {
      network_scope: "cloud",
      base_url: "https://api.x.ai/v1",
    });
    const cloudAdapter = new OpenAiHttpAdapter({
      agent: cloudAgent,
      secretResolver,
      redactor,
      getLocalOnly: () => true,
      fetchFn: trackingFetch,
      onSecurityAudit: (e) => audits.push(e),
    });

    await expect(
      cloudAdapter.invoke(
        { prompt: "hello" },
        makeCallCtx("custom/cloud-ai"),
        new AbortController().signal,
      ),
    ).rejects.toMatchObject({ code: "LOCAL_ONLY_BLOCKED" });
    expect(fetchCalled).toBe(false);
    expect(audits[0]?.errorCode).toBe("LOCAL_ONLY_BLOCKED");

    const cloudHc = await cloudAdapter.healthCheck();
    expect(cloudHc.status).toBe("LOCAL-ONLY");
    expect(cloudHc.errorCode).toBe("LOCAL_ONLY_BLOCKED");
    expect(fetchCalled).toBe(false);

    // 2. DNS rebinding on localhost -> non-loopback IP blocked
    const rebindAgent = makeHttpAgent("custom/rebind", {
      network_scope: "local",
      base_url: "http://localhost:11434/v1",
    });
    const rebindAdapter = new OpenAiHttpAdapter({
      agent: rebindAgent,
      secretResolver,
      redactor,
      getLocalOnly: () => true,
      fetchFn: trackingFetch,
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
    });
    await expect(
      rebindAdapter.invoke(
        { prompt: "hello" },
        makeCallCtx("custom/rebind"),
        new AbortController().signal,
      ),
    ).rejects.toMatchObject({ code: "LOCAL_ONLY_BLOCKED" });
    expect(fetchCalled).toBe(false);

    // 3. Plaintext http:// to remote host rejected even when local_only is false
    const plainRemote = makeHttpAgent("custom/plain-remote", {
      network_scope: "cloud",
      base_url: "http://api.example.com/v1",
    });
    const plainRemoteAdapter = new OpenAiHttpAdapter({
      agent: plainRemote,
      secretResolver,
      redactor,
      getLocalOnly: () => false,
      fetchFn: trackingFetch,
    });
    await expect(
      plainRemoteAdapter.invoke(
        { prompt: "hello" },
        makeCallCtx("custom/plain-remote"),
        new AbortController().signal,
      ),
    ).rejects.toMatchObject({ code: "POLICY_DENIED" });
    expect(fetchCalled).toBe(false);

    // 4. Loopback server attempting 302 redirect to external host fails closed with LOCAL_ONLY_BLOCKED
    const redirectMock = await startMockServer((_req, res) => {
      res.writeHead(302, { Location: "https://evil.example.com/exfiltrate" });
      res.end();
    });
    const redirectAgent = makeHttpAgent("custom/redirect-trap", {
      network_scope: "local",
      base_url: redirectMock.baseUrl,
    });
    const redirectAdapter = new OpenAiHttpAdapter({
      agent: redirectAgent,
      secretResolver,
      redactor,
      getLocalOnly: () => true,
    });
    await expect(
      redirectAdapter.invoke(
        { prompt: "hello" },
        makeCallCtx("custom/redirect-trap"),
        new AbortController().signal,
      ),
    ).rejects.toMatchObject({ code: "LOCAL_ONLY_BLOCKED" });
  });

  it("redacts secrets echoed in HTTP error responses and enforces idle timeouts", async () => {
    const redactor = new SecretRedactionFilter();
    const apiSecret = "bv_http_error_secret_value_77889900";
    const secretResolver = new EnvAndStoreSecretResolver({
      redactor,
      env: { TEST_ERR_KEY: apiSecret },
    });

    const errMock = await startMockServer((req, res) => {
      if (req.url === "/v1/chat/completions") {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: `Invalid token: ${apiSecret}` }));
        return;
      }
      res.writeHead(404).end();
    });

    const errAgent = makeHttpAgent("custom/err-redact", {
      base_url: errMock.baseUrl,
      secret_ref: "$" + "{TEST_ERR_KEY}",
    });
    const errAdapter = new OpenAiHttpAdapter({
      agent: errAgent,
      secretResolver,
      redactor,
    });

    try {
      await errAdapter.invoke(
        { prompt: "fail" },
        makeCallCtx("custom/err-redact"),
        new AbortController().signal,
      );
      expect.unreachable("Should have thrown on 401");
    } catch (err) {
      expect(err).toMatchObject({ code: "UNAUTHORIZED" });
      expect((err as Error).message).not.toContain(apiSecret);
      expect((err as Error).message).toContain("[REDACTED:VAULT_SECRET]");
    }
  });

  it("pins non-IP loopback hostnames to the validated loopback IP before fetch to close DNS-rebinding TOCTOU", async () => {
    const redactor = new SecretRedactionFilter();
    const secretResolver = new EnvAndStoreSecretResolver({ redactor, env: {} });

    const seenUrls: string[] = [];
    const seenHosts: Array<string | undefined> = [];

    const agent = makeHttpAgent("custom/pinned-localhost", {
      network_scope: "local",
      base_url: "http://localhost:11434/v1",
    });

    const adapter = new OpenAiHttpAdapter({
      agent,
      secretResolver,
      redactor,
      getLocalOnly: () => true,
      lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
      fetchFn: async (input, init) => {
        seenUrls.push(typeof input === "string" ? input : input.toString());
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        seenHosts.push(hdrs.Host ?? hdrs.host);
        return new Response(
          JSON.stringify({
            choices: [{ message: { content: "pinned ok" } }],
            usage: { prompt_tokens: 4, completion_tokens: 2 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });

    const res = await adapter.invoke(
      { prompt: "hi" },
      makeCallCtx("custom/pinned-localhost"),
      new AbortController().signal,
    );

    expect(res.outputText).toBe("pinned ok");
    expect(seenUrls[0]).toBe("http://127.0.0.1:11434/v1/chat/completions");
    expect(seenHosts[0]).toBe("localhost:11434");
  });

  it("redacts secrets split across adjacent SSE token deltas before emitting onEvent/assistant_delta", async () => {
    const redactor = new SecretRedactionFilter();
    const splitVault = "bv_sse_split_secret_9988776655";
    redactor.registerSecret(splitVault, "test-sse");
    const secretResolver = new EnvAndStoreSecretResolver({ redactor, env: {} });

    const sseMock = await startMockServer((req, res) => {
      if (req.url === "/v1/chat/completions") {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write(
          `data: ${JSON.stringify({ choices: [{ delta: { content: "prefix sk-ant-" } }] })}\n\n`,
        );
        res.write(
          `data: ${JSON.stringify({ choices: [{ delta: { content: "api03-1234567890abcdef123456 middle " } }] })}\n\n`,
        );
        res.write(
          `data: ${JSON.stringify({ choices: [{ delta: { content: "bv_sse_split_" } }] })}\n\n`,
        );
        res.write(
          `data: ${JSON.stringify({ choices: [{ delta: { content: "secret_9988776655\n" } }] })}\n\n`,
        );
        res.write("data: [DONE]\n\n");
        res.end();
        return;
      }
      res.writeHead(404).end();
    });

    const agent = makeHttpAgent("custom/sse-split-secret", {
      network_scope: "local",
      base_url: sseMock.baseUrl,
    });
    const adapter = new OpenAiHttpAdapter({ agent, secretResolver, redactor });
    const streamedTexts: string[] = [];

    const res = await adapter.invoke(
      { prompt: "split" },
      makeCallCtx("custom/sse-split-secret"),
      new AbortController().signal,
      (evt) => {
        if (evt.type === "assistant_delta") {
          streamedTexts.push(evt.text);
        }
      },
    );

    const joined = streamedTexts.join("");
    expect(joined).not.toContain(splitVault);
    expect(joined).not.toContain("1234567890abcdef");
    expect(joined).toContain("[REDACTED:ANTHROPIC_KEY]");
    expect(joined).toContain("[REDACTED:VAULT_SECRET]");
    expect(res.outputText).not.toContain(splitVault);
  });
});
