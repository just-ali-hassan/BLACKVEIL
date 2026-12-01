import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { PolicyGuardError } from "@blackveil/core";
import { afterEach, describe, expect, it } from "vitest";
import {
  clearIsolatedProfileTransientState,
  prepareIsolatedBrowserProfile,
  verifyBrowserProfileAcl,
} from "../../src/browser/profile-manager.js";

const tempDirs: string[] = [];

async function makeTempHome(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "bv-browser-home-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  }
});

describe("Browser Profile Isolation & NTFS ACL Manager", () => {
  it("creates isolated profile strictly under BLACKVEIL_HOME/browser_profiles/<profile_id>/ with PROTECTED_DACL", async () => {
    const home = await makeTempHome();
    const paths = await prepareIsolatedBrowserProfile({
      blackveilHome: home,
      profileId: "agent-alpha",
    });

    expect(paths.profileId).toBe("agent-alpha");
    expect(paths.profileDir).toBe(
      path.join(paths.blackveilHome, "browser_profiles", "agent-alpha"),
    );
    expect(fsSync.existsSync(paths.profileDir)).toBe(true);

    const acl = await verifyBrowserProfileAcl(paths.profileDir);
    expect(acl.protectedDacl).toBe(true);
    expect(acl.allowedSidsOnly).toBe(true);
    expect(acl.unexpectedSids).toEqual([]);
  });

  it("rejects traversal, malformed profile IDs, junction ancestors before mkdir, and real user browser data directories", async () => {
    const home = await makeTempHome();

    for (const badId of ["../escape", "a/b", "a\\b", "CON", "NUL", "", ".hidden"]) {
      let caught: unknown;
      try {
        await prepareIsolatedBrowserProfile({ blackveilHome: home, profileId: badId });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(PolicyGuardError);
    }

    const fakeChromeHome = path.join(home, "Google", "Chrome", "User Data");
    let overlapErr: unknown;
    try {
      await prepareIsolatedBrowserProfile({ blackveilHome: fakeChromeHome, profileId: "default" });
    } catch (err) {
      overlapErr = err;
    }
    expect(overlapErr).toBeInstanceOf(PolicyGuardError);
    expect((overlapErr as PolicyGuardError).code).toBe("BLACKLIST_DENIED");

    const fakeEdgeHome = path.join(home, "Microsoft", "Edge", "User Data");
    let edgeErr: unknown;
    try {
      await prepareIsolatedBrowserProfile({ blackveilHome: fakeEdgeHome, profileId: "default" });
    } catch (err) {
      edgeErr = err;
    }
    expect(edgeErr).toBeInstanceOf(PolicyGuardError);
    expect((edgeErr as PolicyGuardError).code).toBe("BLACKLIST_DENIED");

    // Junction ancestor must fail BEFORE mkdir creates nested directories inside target
    const targetDir = path.join(home, "junction-target");
    const junctionPath = path.join(home, "junction-link");
    await fs.mkdir(targetDir, { recursive: true });
    await fs.symlink(targetDir, junctionPath, process.platform === "win32" ? "junction" : "dir");

    const nestedThroughJunction = path.join(junctionPath, "should-not-create");
    let junctionErr: unknown;
    try {
      await prepareIsolatedBrowserProfile({
        blackveilHome: nestedThroughJunction,
        profileId: "default",
      });
    } catch (err) {
      junctionErr = err;
    }
    expect(junctionErr).toBeInstanceOf(PolicyGuardError);
    expect((junctionErr as PolicyGuardError).code).toBe("BLACKLIST_DENIED");
    expect(fsSync.existsSync(path.join(targetDir, "should-not-create"))).toBe(false);
  });

  it("cleans stale DevToolsActivePort on prepare and clears transient cookies, history, preferences, and storage on disposal", async () => {
    const home = await makeTempHome();
    const paths = await prepareIsolatedBrowserProfile({
      blackveilHome: home,
      profileId: "clean-test",
    });

    await fs.writeFile(paths.devToolsActivePortPath, "9222\n/devtools/browser/abc\n", "utf8");
    await fs.mkdir(path.join(paths.profileDir, "Default", "Local Storage"), { recursive: true });
    await fs.writeFile(path.join(paths.profileDir, "Default", "Cookies"), "fake-cookie-db", "utf8");
    await fs.writeFile(path.join(paths.profileDir, "Default", "History"), "fake-history", "utf8");
    await fs.writeFile(
      path.join(paths.profileDir, "Default", "History-journal"),
      "fake-journal",
      "utf8",
    );
    await fs.writeFile(path.join(paths.profileDir, "Default", "Preferences"), "{}", "utf8");
    await fs.writeFile(path.join(paths.profileDir, "Default", "Visited Links"), "links", "utf8");

    const preparedAgain = await prepareIsolatedBrowserProfile({
      blackveilHome: home,
      profileId: "clean-test",
    });
    expect(fsSync.existsSync(preparedAgain.devToolsActivePortPath)).toBe(false);

    await fs.writeFile(paths.devToolsActivePortPath, "9223\n/devtools/browser/def\n", "utf8");
    await clearIsolatedProfileTransientState(paths.profileDir);
    expect(fsSync.existsSync(paths.devToolsActivePortPath)).toBe(false);
    expect(fsSync.existsSync(path.join(paths.profileDir, "Default", "Cookies"))).toBe(false);
    expect(fsSync.existsSync(path.join(paths.profileDir, "Default", "History"))).toBe(false);
    expect(fsSync.existsSync(path.join(paths.profileDir, "Default", "History-journal"))).toBe(
      false,
    );
    expect(fsSync.existsSync(path.join(paths.profileDir, "Default", "Preferences"))).toBe(false);
    expect(fsSync.existsSync(path.join(paths.profileDir, "Default", "Visited Links"))).toBe(false);
    expect(fsSync.existsSync(path.join(paths.profileDir, "Default", "Local Storage"))).toBe(false);
  });
});
