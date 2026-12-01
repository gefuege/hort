/// <reference types="vite/client" />
import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import headersFile from "../public/_headers?raw";
import redirectsFile from "../public/_redirects?raw";
import { SESSION_COOKIE } from "../src/account";
import { SECURITY_HEADERS } from "../src/entry";

const pages = import.meta.glob("../public/**/*.{html,css}", { query: "?raw", import: "default", eager: true }) as Record<
  string,
  string
>;

describe("security headers (contract §8.3)", () => {
  it("static asset headers match the API headers", () => {
    const block = headersFile.split("\n\n")[0].split("\n").slice(1);
    const fromFile = Object.fromEntries(block.map((l: string) => [l.slice(0, l.indexOf(":")).trim(), l.slice(l.indexOf(":") + 1).trim()]));
    expect(fromFile).toEqual(SECURITY_HEADERS);
  });

  it("the CSP allows scripts from self and WebAssembly compilation only, locks workers and Trusted Types, and denies framing", () => {
    expect(SECURITY_HEADERS["Content-Security-Policy"]).toContain("script-src 'self' 'wasm-unsafe-eval';");
    expect(SECURITY_HEADERS["Content-Security-Policy"]).toContain("worker-src 'self';");
    expect(SECURITY_HEADERS["Content-Security-Policy"]).toContain("require-trusted-types-for 'script';");
    expect(SECURITY_HEADERS["Content-Security-Policy"]).toContain("trusted-types hort-worker");
    expect(SECURITY_HEADERS["X-Frame-Options"]).toBe("DENY");
  });
});

describe("assets", () => {
  it("load nothing from another origin and no inline script", () => {
    const files = Object.entries(pages);
    expect(Object.keys(pages)).toContain("../public/console.html");
    // Outbound links (<a href>) are fine; every other reference must be same-origin.
    const loaded = /(?:<(?:link|script|img|iframe|source)\b[^>]*?\s(?:src|href)=|url\(|@import\s+)["']?(?:https?:)?\/\/([^/"')\s]+)/gi;
    for (const [file, text] of files) {
      for (const m of text.matchAll(loaded)) expect(m[1], `${file}: ${m[0]}`).toBe("hort.pm");
      // The only scripts are the theme script, the landing page script, the invite page script and the app bundle from this origin; nothing inline.
      for (const tag of text.match(/<script\b[^>]*>[^<]*<\/script>|<script\b/gi) ?? []) {
        expect(['<script src="/theme.js"></script>', '<script src="/home.js" defer></script>', '<script src="/invite.js" defer></script>', '<script type="module" src="/js/app.js"></script>'], file).toContain(tag);
      }
    }
  });

  it("exposes landmarks, responsive popover nav, and privacy storage disclosure", () => {
    const index = pages["../public/index.html"];
    expect(index).toContain('class="skip-link"');
    expect(index).toContain('<header class="m-nav">');
    expect(index).toContain('<nav class="site-nav" aria-label="Primary">');
    expect(index).toContain('popovertarget="site-menu"');
    expect(index).toContain('popover="auto"');
    expect(index).toContain('<pre tabindex="0" role="region"');
    expect(index).toContain("<code>");

    const consoleHtml = pages["../public/console.html"];
    expect(consoleHtml).toContain('class="skip-link"');
    expect(consoleHtml).toContain('<nav class="site-nav tabs" aria-label="Primary"');
    expect(consoleHtml).toContain('popovertarget="app-menu"');

    const privacy = pages["../public/privacy.html"];
    expect(privacy).toContain("hort.theme");
  });
});

describe("console routes", () => {
  it("serve the one console page for every view and send /login and /recover to a view", () => {
    const rules = Object.fromEntries(
      redirectsFile
        .trim()
        .split("\n")
        .map((l: string) => {
          const [from, to, code] = l.split(/\s+/);
          return [from, `${to} ${code}`];
        }),
    );
    expect(rules).toEqual({
      "/login": "/vault 302",
      "/recover": "/access 302",
      "/vault": "/console 200",
      "/devices": "/console 200",
      "/access": "/console 200",
      "/r/*": "/console 200",
      "/s/*": "/console 200",
    });
  });
});

describe("landing page", () => {
  const get = (headers: Record<string, string>) => exports.default.fetch(new Request("https://hort.pm/", { headers, redirect: "manual" }));
  const session = `${SESSION_COOKIE}=m16gp5vgwg60a8f37gvecy9khg.token`;

  it("sends a typed visit with a session to the vault", async () => {
    const res = await get({ Cookie: session, "Sec-Fetch-Site": "none" });
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("/vault");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
  });

  it("shows the landing page without a session and for links inside the site", async () => {
    for (const headers of [{ "Sec-Fetch-Site": "none" } as Record<string, string>, { Cookie: session, "Sec-Fetch-Site": "same-origin" }, { Cookie: `${SESSION_COOKIE}=`, "Sec-Fetch-Site": "none" }]) {
      const res = await get(headers);
      expect(res.status).toBe(200);
      expect(await res.text()).toContain("Hort – secrets for you and your agents.");
    }
  });
});
