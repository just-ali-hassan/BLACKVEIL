import { PolicyGuardError, validateAndCompilePolicy } from "@blackveil/core";
import { describe, expect, it } from "vitest";
import { BrowserGuard } from "../../src/browser/browser-guard.js";

function expectGuardCode(err: unknown, expectedCode: string): void {
  expect(err).toBeInstanceOf(PolicyGuardError);
  expect((err as PolicyGuardError).code).toBe(expectedCode);
}

describe("BrowserGuard", () => {
  it("permits only http:, https:, and exact about:blank", async () => {
    const guard = new BrowserGuard({
      localOnly: false,
      daemonPort: 4242,
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
    });

    const blank = await guard.validateUrl("about:blank");
    expect(blank.isAboutBlank).toBe(true);

    const local = await guard.validateUrl("http://127.0.0.1:5173/dashboard");
    expect(local.isLoopback).toBe(true);
    expect(local.port).toBe(5173);

    const remote = await guard.validateUrl("https://example.com/docs");
    expect(remote.isLoopback).toBe(false);
    expect(remote.hostname).toBe("example.com");
  });

  it("rejects file:, chrome:, edge:, chrome-extension:, javascript:, data:, and custom schemes with BLACKLIST_DENIED", async () => {
    const guard = new BrowserGuard({ localOnly: false, daemonPort: 4242 });

    const forbiddenUrls = [
      "file:///C:/Windows/win.ini",
      "chrome://settings",
      "edge://settings/passwords",
      "chrome-extension://abcdefghijklmnop/popup.html",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "about:config",
      "devtools://devtools/bundled/inspector.html",
      "view-source:https://example.com",
      "vbscript:msgbox(1)",
      "customapp://launch?token=123",
    ];

    for (const url of forbiddenUrls) {
      let caught: unknown;
      try {
        await guard.validateUrl(url, { context: "navigation" });
      } catch (err) {
        caught = err;
      }
      expectGuardCode(caught, "BLACKLIST_DENIED");
    }
  });

  it("permits safe inline raster image data: URLs only for Image subresources and blocks SVG data: URLs", async () => {
    const guard = new BrowserGuard({ localOnly: false });

    const safePng =
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    const allowed = await guard.validateUrl(safePng, {
      context: "subresource",
      resourceType: "Image",
    });
    expect(allowed.isInlineSafeImage).toBe(true);

    let svgCaught: unknown;
    try {
      await guard.validateUrl("data:image/svg+xml;base64,PHN2Zz48c2NyaXB0Lz48L3N2Zz4=", {
        context: "subresource",
        resourceType: "Image",
      });
    } catch (err) {
      svgCaught = err;
    }
    expectGuardCode(svgCaught, "BLACKLIST_DENIED");

    let scriptSubCaught: unknown;
    try {
      await guard.validateUrl(safePng, {
        context: "subresource",
        resourceType: "Script",
      });
    } catch (err) {
      scriptSubCaught = err;
    }
    expectGuardCode(scriptSubCaught, "BLACKLIST_DENIED");
  });

  it("blocks banking, crypto, password vaults, 2FA portals, subdomains, IDN/punycode, and Cyrillic/Greek confusable homoglyphs", async () => {
    const policy = validateAndCompilePolicy({
      version: 1,
      default_trust_preset: "balanced",
      approval_ttl_ms: 300_000,
      blacklists: {
        paths: [],
        windows: [],
        domains: ["bánk.com", "internal.corp"],
      },
    });
    const guard = new BrowserGuard({
      localOnly: false,
      policy,
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
    });

    const blockedDomains = [
      "https://chase.com/login",
      "https://secure.paypal.com/signin",
      "https://pro.coinbase.com/trade",
      "https://vault.bitwarden.com/",
      "https://1password.com/",
      "https://accounts.google.com/signin",
      "https://github.com/settings/security",
      "https://onlinebanking.example.org/",
      "https://bánk.com/login",
      "https://xn--bnk-ela.com/login",
      "https://auth.xn--bnk-ela.com/",
      "https://sub.internal.corp/",
      // Cyrillic 'а' (U+0430) in pаypal.com and 'і' (U+0456) in bіtwarden.com
      "https://p\u0430ypal.com/signin",
      "https://xn--pypal-4ve.com/signin",
      "https://b\u0456twarden.com/",
      // Greek 'ο' (U+03BF) in accounts.gοοgle.com
      "https://accounts.g\u03BF\u03BFgle.com/",
    ];

    for (const url of blockedDomains) {
      let caught: unknown;
      try {
        await guard.validateUrl(url);
      } catch (err) {
        caught = err;
      }
      expectGuardCode(caught, "BLACKLIST_DENIED");
    }
  });

  it("enforces Local-Only Mode with LOCAL_ONLY_BLOCKED, DNS pinning, and redirect blocking", async () => {
    const guard = new BrowserGuard({
      localOnly: true,
      daemonPort: 4242,
      lookupFn: async (hostname) => {
        if (hostname === "localhost") {
          return [{ address: "127.0.0.1", family: 4 }];
        }
        return [{ address: "93.184.216.34", family: 4 }];
      },
    });

    const ok = await guard.validateUrl("http://localhost:5173/");
    expect(ok.isLoopback).toBe(true);
    expect(ok.resolvedIps).toEqual(["127.0.0.1"]);

    for (const remoteUrl of [
      "https://example.com/",
      "http://8.8.8.8/api",
      "https://192.168.1.10/",
    ]) {
      let caught: unknown;
      try {
        await guard.validateUrl(remoteUrl);
      } catch (err) {
        caught = err;
      }
      expectGuardCode(caught, "LOCAL_ONLY_BLOCKED");
    }

    let redirectCaught: unknown;
    try {
      await guard.validateRedirect("http://127.0.0.1:5173/start", "https://8.8.8.8/exfil");
    } catch (err) {
      redirectCaught = err;
    }
    expectGuardCode(redirectCaught, "LOCAL_ONLY_BLOCKED");

    // DNS rebinding where localhost resolves to a non-loopback IP must fail closed
    const rebindGuard = new BrowserGuard({
      localOnly: true,
      lookupFn: async () => [{ address: "198.51.100.42", family: 4 }],
    });
    let rebindCaught: unknown;
    try {
      await rebindGuard.validateUrl("http://localhost:5173/");
    } catch (err) {
      rebindCaught = err;
    }
    expectGuardCode(rebindCaught, "LOCAL_ONLY_BLOCKED");
  });

  it("blocks blackveild self-port, restricted browser ports (22, 25, 137, 445), DNS failures in localOnly=false, and DNS-rebinding SSRF", async () => {
    const guard = new BrowserGuard({
      localOnly: false,
      daemonPort: 4242,
      lookupFn: async (host) => {
        if (host === "rebind.example.com") {
          return [{ address: "127.0.0.1", family: 4 }];
        }
        if (host === "failing-dns.example") {
          throw new Error("ENOTFOUND");
        }
        return [{ address: "93.184.216.34", family: 4 }];
      },
    });

    const blocked = [
      "http://127.0.0.1:4242/api/v1/status",
      "http://localhost:4242/",
      "http://127.0.0.1:22/",
      "http://127.0.0.1:25/",
      "http://127.0.0.1:137/",
      "http://127.0.0.1:445/",
      "https://rebind.example.com:8080/",
      "https://failing-dns.example/page",
      "http://169.254.169.254/latest/meta-data/",
    ];

    for (const url of blocked) {
      let caught: unknown;
      try {
        await guard.validateUrl(url);
      } catch (err) {
        caught = err;
      }
      expectGuardCode(caught, "BLACKLIST_DENIED");
    }
  });

  it("validates ws:/wss: URLs against Local-Only, daemonPort, restricted ports, and confusable blacklists", async () => {
    const guard = new BrowserGuard({
      localOnly: true,
      daemonPort: 4242,
      lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
    });

    const localWs = await guard.validateWebSocketUrl("ws://127.0.0.1:5173/socket");
    expect(localWs.isLoopback).toBe(true);

    let remoteWsErr: unknown;
    try {
      await guard.validateWebSocketUrl("wss://evil.example/ws");
    } catch (e) {
      remoteWsErr = e;
    }
    expectGuardCode(remoteWsErr, "LOCAL_ONLY_BLOCKED");

    for (const badWs of [
      "ws://127.0.0.1:4242/ws",
      "ws://127.0.0.1:22/",
      "wss://p\u0430ypal.com/ws",
      "wss://coinbase.com/ws",
    ]) {
      let err: unknown;
      try {
        await guard.validateWebSocketUrl(badWs);
      } catch (e) {
        err = e;
      }
      expectGuardCode(err, "BLACKLIST_DENIED");
    }
  });
});
