import { describe, expect, it, vi } from "vite-plus/test";
import {
  createPkcePair,
  discoverAuthorizationServer,
  parseAuthorizationServerMetadata,
  supportsAuthorizationCodePkce,
} from "./oauth-discovery.js";

const goodMetadata = {
  issuer: "https://kaneo.example.com/api",
  authorization_endpoint: "https://kaneo.example.com/api/mcp/authorize",
  token_endpoint: "https://kaneo.example.com/api/mcp/token",
  registration_endpoint: "https://kaneo.example.com/api/mcp/register",
  response_types_supported: ["code"],
  grant_types_supported: ["authorization_code"],
  code_challenge_methods_supported: ["S256"],
  token_endpoint_auth_methods_supported: ["none"],
};

describe("parseAuthorizationServerMetadata", () => {
  it("parses a well-formed document", () => {
    expect(parseAuthorizationServerMetadata(goodMetadata)).toMatchObject({
      issuer: "https://kaneo.example.com/api",
      token_endpoint: "https://kaneo.example.com/api/mcp/token",
    });
  });

  it("rejects documents missing required endpoints", () => {
    expect(parseAuthorizationServerMetadata({ issuer: "x" })).toBeNull();
    expect(parseAuthorizationServerMetadata(null)).toBeNull();
    expect(parseAuthorizationServerMetadata("nope")).toBeNull();
  });
});

describe("supportsAuthorizationCodePkce", () => {
  it("requires S256 challenge support", () => {
    expect(supportsAuthorizationCodePkce(goodMetadata)).toBe(true);
    expect(
      supportsAuthorizationCodePkce({
        ...goodMetadata,
        code_challenge_methods_supported: ["plain"],
      }),
    ).toBe(false);
    expect(
      supportsAuthorizationCodePkce({
        ...goodMetadata,
        grant_types_supported: ["refresh_token"],
      }),
    ).toBe(false);
  });
});

describe("discoverAuthorizationServer", () => {
  it("returns the first usable metadata document", async () => {
    const fetchFn = vi.fn(async (url: string) => {
      if (url.endsWith("/.well-known/oauth-authorization-server/api")) {
        return new Response(JSON.stringify(goodMetadata), { status: 200 });
      }
      return new Response("nope", { status: 404 });
    });
    const result = await discoverAuthorizationServer(
      "https://kaneo.example.com/",
      fetchFn as never,
    );
    expect(result.status).toBe("available");
    if (result.status === "available") {
      expect(result.metadata.token_endpoint).toContain("/api/mcp/token");
    }
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("falls through 404s and reports unavailable", async () => {
    const fetchFn = vi.fn(async () => new Response("nope", { status: 404 }));
    const result = await discoverAuthorizationServer(
      "https://kaneo.example.com",
      fetchFn as never,
    );
    expect(result.status).toBe("unavailable");
    expect(fetchFn).toHaveBeenCalledTimes(3);
  });
});

describe("createPkcePair", () => {
  it("produces a base64url verifier + S256 challenge", () => {
    const { codeVerifier, codeChallenge } = createPkcePair();
    expect(codeVerifier).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(codeChallenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(codeVerifier).not.toBe(codeChallenge);
  });
});
