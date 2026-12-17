import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vite-plus/test";
import { AuthService } from "./auth-service.js";

const {
  loadCredentialsMock,
  clearCredentialsMock,
  saveCredentialsMock,
  requestDeviceCodeMock,
  pollDeviceAccessTokenMock,
  openMock,
  discoverMock,
  pkceMock,
  registerClientMock,
} = vi.hoisted(() => ({
  loadCredentialsMock: vi.fn(),
  clearCredentialsMock: vi.fn(),
  saveCredentialsMock: vi.fn(),
  requestDeviceCodeMock: vi.fn(),
  pollDeviceAccessTokenMock: vi.fn(),
  openMock: vi.fn(),
  discoverMock: vi.fn(),
  pkceMock: vi.fn(),
  registerClientMock: vi.fn(),
}));

vi.mock("./token-store.js", () => ({
  loadCredentials: loadCredentialsMock,
  clearCredentials: clearCredentialsMock,
  saveCredentials: saveCredentialsMock,
}));

vi.mock("./device-flow.js", () => ({
  requestDeviceCode: requestDeviceCodeMock,
  pollDeviceAccessToken: pollDeviceAccessTokenMock,
}));

vi.mock("open", () => ({
  default: openMock,
}));

vi.mock("./oauth-discovery.js", () => ({
  discoverAuthorizationServer: discoverMock,
  createPkcePair: pkceMock,
  registerOAuthClient: registerClientMock,
}));

describe("AuthService", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    loadCredentialsMock.mockReset();
    clearCredentialsMock.mockReset();
    saveCredentialsMock.mockReset();
    requestDeviceCodeMock.mockReset();
    pollDeviceAccessTokenMock.mockReset();
    openMock.mockReset();
    discoverMock.mockReset();
    pkceMock.mockReset();
    registerClientMock.mockReset();
    registerClientMock.mockResolvedValue({
      clientId: "registered-client-id",
      redirectUris: [],
    });
    // Default: discovery unavailable, so existing device-flow tests keep
    // their behavior unless a test opts into OAuth.
    discoverMock.mockResolvedValue({
      status: "unavailable",
      reason: "test default",
    });
    // Default PKCE pair (two calls per flow: verifier + state).
    pkceMock.mockReturnValue({
      codeVerifier: "test-verifier",
      codeChallenge: "test-challenge",
    });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("reuses the cached token when validation succeeds", async () => {
    const timeoutSpy = vi.spyOn(AbortSignal, "timeout");
    loadCredentialsMock.mockResolvedValue({
      version: 1,
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
      accessToken: "cached-token",
    });
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ user: { id: "user-1" } }), {
        status: 200,
      }),
    );
    globalThis.fetch = fetchMock as typeof fetch;

    const service = new AuthService({
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
    });

    await expect(service.getAccessToken()).resolves.toBe("cached-token");
    expect(timeoutSpy).toHaveBeenCalledWith(10_000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const requestInit = fetchMock.mock.calls[0]?.[1] as
      | { signal?: AbortSignal }
      | undefined;
    expect(requestInit?.signal).toBeInstanceOf(AbortSignal);
    expect(clearCredentialsMock).not.toHaveBeenCalled();
    expect(requestDeviceCodeMock).not.toHaveBeenCalled();
  });

  it("keeps the cached token when validation cannot confirm validity", async () => {
    loadCredentialsMock.mockResolvedValue({
      version: 1,
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
      accessToken: "cached-token",
    });
    globalThis.fetch = vi
      .fn()
      .mockRejectedValue(
        new Error("temporary network failure"),
      ) as typeof fetch;

    const service = new AuthService({
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
    });

    await expect(service.getAccessToken()).resolves.toBe("cached-token");
    expect(clearCredentialsMock).not.toHaveBeenCalled();
    expect(requestDeviceCodeMock).not.toHaveBeenCalled();
  });

  it("clears the cached token and starts device auth after a 401", async () => {
    loadCredentialsMock.mockResolvedValue({
      version: 1,
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
      accessToken: "expired-token",
    });
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ message: "Unauthorized" }), {
        status: 401,
      }),
    ) as typeof fetch;
    requestDeviceCodeMock.mockResolvedValue({
      device_code: "device-code",
      user_code: "ABCD-EFGH",
      verification_uri: "https://verify.example.com",
      interval: 5,
    });
    pollDeviceAccessTokenMock.mockResolvedValue("fresh-token");

    const service = new AuthService({
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
    });

    await expect(service.getAccessToken()).resolves.toBe("fresh-token");
    expect(clearCredentialsMock).toHaveBeenCalledTimes(1);
    expect(requestDeviceCodeMock).toHaveBeenCalledWith(
      "https://api.example.com",
      "kaneo-mcp",
    );
    expect(saveCredentialsMock).toHaveBeenCalledWith({
      version: 1,
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
      accessToken: "fresh-token",
    });
  });

  it("uses authorization-code flow when OAuth metadata advertises PKCE", async () => {
    loadCredentialsMock.mockResolvedValue(null);
    discoverMock.mockResolvedValue({
      status: "available",
      metadata: {
        issuer: "https://api.example.com/api",
        authorization_endpoint: "https://api.example.com/api/mcp/authorize",
        token_endpoint: "https://api.example.com/api/mcp/token",
      },
    });
    openMock.mockResolvedValue(undefined);

    const fetchMock = vi.fn(
      async (url: string | URL | Request, _init?: RequestInit) => {
        const href = String(url);
        if (href.includes("/api/mcp/token")) {
          return new Response(JSON.stringify({ access_token: "oauth-token" }), {
            status: 200,
          });
        }
        return new Response("{}", { status: 200 });
      },
    );
    globalThis.fetch = fetchMock as typeof fetch;

    const service = new AuthService({
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
    });

    const tokenPromise = service.getAccessToken();
    // Let discovery + loopback listen settle, then hit the callback the
    // same way a browser redirect would.
    await vi.waitFor(() => expect(openMock).toHaveBeenCalledTimes(1));
    const authorizeUrl = String(openMock.mock.calls[0]?.[0]);
    const redirectUri = new URL(authorizeUrl).searchParams.get("redirect_uri");
    const state = new URL(authorizeUrl).searchParams.get("state");
    expect(redirectUri).toContain("127.0.0.1");
    const callback = new URL(redirectUri as string);
    callback.searchParams.set("code", "test-code");
    callback.searchParams.set("state", state ?? "");
    // Real fetch: the loopback server is a genuine node:http server.
    await originalFetch(callback.toString());

    await expect(tokenPromise).resolves.toBe("oauth-token");
    expect(requestDeviceCodeMock).not.toHaveBeenCalled();
    // Kaneo rejects unregistered client ids (invalid_client), so the flow
    // must register first and authorize with the issued id.
    expect(registerClientMock).toHaveBeenCalledTimes(1);
    expect(new URL(authorizeUrl).searchParams.get("client_id")).toBe(
      "registered-client-id",
    );
    expect(saveCredentialsMock).toHaveBeenCalledWith({
      version: 1,
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
      accessToken: "oauth-token",
      oauthClientId: "registered-client-id",
    });
  });

  it("falls back to device flow when the OAuth flow fails", async () => {
    loadCredentialsMock.mockResolvedValue(null);
    discoverMock.mockResolvedValue({
      status: "available",
      metadata: {
        issuer: "https://api.example.com/api",
        authorization_endpoint: "https://api.example.com/api/mcp/authorize",
        token_endpoint: "https://api.example.com/api/mcp/token",
      },
    });
    openMock.mockResolvedValue(undefined);
    // Token endpoint rejects: OAuth path must fail soft into device flow.
    globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
      if (String(url).includes("/api/mcp/token")) {
        return new Response(JSON.stringify({ error: "invalid_grant" }), {
          status: 400,
        });
      }
      return new Response("{}", { status: 200 });
    }) as typeof fetch;
    requestDeviceCodeMock.mockResolvedValue({
      device_code: "device-code",
      user_code: "ABCD-EFGH",
      verification_uri: "https://verify.example.com",
      interval: 5,
    });
    pollDeviceAccessTokenMock.mockResolvedValue("device-token");

    const service = new AuthService({
      baseUrl: "https://api.example.com",
      clientId: "kaneo-mcp",
    });
    const tokenPromise = service.getAccessToken();
    await vi.waitFor(() => expect(openMock).toHaveBeenCalledTimes(1));
    const redirectUri = new URL(
      String(openMock.mock.calls[0]?.[0]),
    ).searchParams.get("redirect_uri");
    const state = new URL(String(openMock.mock.calls[0]?.[0])).searchParams.get(
      "state",
    );
    const callback = new URL(redirectUri as string);
    callback.searchParams.set("code", "bad-code");
    callback.searchParams.set("state", state ?? "");
    await originalFetch(callback.toString()).catch(() => undefined);

    await expect(tokenPromise).resolves.toBe("device-token");
    expect(requestDeviceCodeMock).toHaveBeenCalledTimes(1);
  });
});
