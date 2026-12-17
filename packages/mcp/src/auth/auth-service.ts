import { createServer } from "node:http";
import open from "open";
import { pollDeviceAccessToken, requestDeviceCode } from "./device-flow.js";
import {
  createPkcePair,
  discoverAuthorizationServer,
  registerOAuthClient,
  type OAuthAuthorizationServerMetadata,
} from "./oauth-discovery.js";
import {
  clearCredentials,
  loadCredentials,
  type StoredCredentials,
  saveCredentials,
} from "./token-store.js";

export type AuthServiceOptions = {
  baseUrl: string;
  clientId: string;
  apiKey?: string;
  /** Force the legacy device flow even when OAuth metadata is available. */
  forceDeviceFlow?: boolean;
  /** Loopback redirect port for the authorization-code flow (default 0 = ephemeral). */
  redirectPort?: number;
};

type TokenValidationResult = "valid" | "invalid" | "unknown";

export class AuthService {
  readonly baseUrl: string;
  readonly clientId: string;
  private readonly apiKey?: string;
  private readonly forceDeviceFlow: boolean;
  private readonly redirectPort: number;
  private activeGetAccessTokenPromise?: Promise<string>;

  constructor(options: AuthServiceOptions) {
    this.baseUrl = options.baseUrl;
    this.clientId = options.clientId;
    this.apiKey = options.apiKey;
    this.forceDeviceFlow = options.forceDeviceFlow ?? false;
    this.redirectPort = options.redirectPort ?? 0;
  }

  /**
   * True when a pre-created Kaneo API key is used instead of the interactive
   * device flow. Callers use this to avoid clearing/retrying auth on a 401.
   */
  get usingApiKey(): boolean {
    return Boolean(this.apiKey);
  }

  async clearToken(): Promise<void> {
    // Nothing to clear for API-key auth; the key is static config.
    if (this.apiKey) return;
    await clearCredentials();
  }

  private async validateAccessToken(
    token: string,
  ): Promise<TokenValidationResult> {
    try {
      const signal = AbortSignal.timeout(10_000);
      const res = await fetch(`${this.baseUrl}/api/auth/get-session`, {
        headers: { Authorization: `Bearer ${token}` },
        signal,
      });
      if (res.status === 401) {
        return "invalid";
      }
      if (!res.ok) {
        return "unknown";
      }
      const data = (await res.json().catch(() => null)) as {
        user?: { id?: string };
      } | null;
      return data?.user?.id ? "valid" : "unknown";
    } catch {
      return "unknown";
    }
  }

  private log(msg: string): void {
    console.error(`[kaneo-mcp] ${msg}`);
  }

  /**
   * Authorization-code + PKCE against the discovered token endpoint.
   * Opens the system browser to the authorization endpoint and waits for
   * the loopback redirect carrying the code, then exchanges it.
   */
  private async runAuthorizationCodeFlow(
    metadata: OAuthAuthorizationServerMetadata,
    preferredClientId?: string,
  ): Promise<{ accessToken: string; oauthClientId: string }> {
    const { codeVerifier, codeChallenge } = createPkcePair();
    const state = createPkcePair().codeVerifier;

    return new Promise<{ accessToken: string; oauthClientId: string }>(
      (resolve, reject) => {
        const server = createServer((req, res) => {
          const url = new URL(req.url ?? "/", "http://127.0.0.1");
          if (url.pathname !== "/callback") {
            res.writeHead(404).end("Not found");
            return;
          }
          const error = url.searchParams.get("error");
          const code = url.searchParams.get("code");
          const returnedState = url.searchParams.get("state");
          res
            .writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
            .end(
              code && !error
                ? "<html><body>Authorization complete — you can close this tab.</body></html>"
                : "<html><body>Authorization failed — you can close this tab.</body></html>",
            );
          server.close();
          if (error) {
            reject(
              new Error(`authorization endpoint returned error: ${error}`),
            );
            return;
          }
          if (!code) {
            reject(new Error("authorization endpoint returned no code"));
            return;
          }
          if (returnedState !== state) {
            reject(new Error("authorization state mismatch"));
            return;
          }
          void this.exchangeAuthorizationCode(
            metadata,
            oauthClientId,
            code,
            codeVerifier,
            redirectUri,
          ).then(
            (accessToken) => resolve({ accessToken, oauthClientId }),
            reject,
          );
        });

        let redirectUri = "";
        let oauthClientId = preferredClientId ?? "";
        const onError = (error: Error) => {
          server.close();
          reject(error);
        };
        server.once("error", onError);
        server.listen(this.redirectPort, "127.0.0.1", async () => {
          const address = server.address();
          const port =
            typeof address === "object" && address !== null
              ? address.port
              : this.redirectPort;
          redirectUri = `http://127.0.0.1:${port}/callback`;
          try {
            // Kaneo requires a dynamically registered client; the static
            // device-flow client_id is rejected (invalid_client). Register
            // when we have no persisted id yet, then authorize with that id.
            if (!oauthClientId) {
              oauthClientId = (
                await registerOAuthClient(metadata, redirectUri, "kaneo-mcp")
              ).clientId;
            }
          } catch (error: unknown) {
            server.close();
            reject(
              error instanceof Error
                ? error
                : new Error("client registration failed"),
            );
            return;
          }
          const authorize = new URL(metadata.authorization_endpoint);
          authorize.searchParams.set("response_type", "code");
          authorize.searchParams.set("client_id", oauthClientId);
          authorize.searchParams.set("redirect_uri", redirectUri);
          authorize.searchParams.set("code_challenge", codeChallenge);
          authorize.searchParams.set("code_challenge_method", "S256");
          authorize.searchParams.set("state", state);
          this.log(`Open ${authorize.toString()} and approve access.`);
          void open(authorize.toString()).catch(() => {
            this.log(
              "Could not open a browser automatically; use the URL above.",
            );
          });
        });

        const timer = setTimeout(
          () => {
            server.close();
            reject(
              new Error("authorization-code flow timed out after 5 minutes"),
            );
          },
          5 * 60 * 1000,
        );
        timer.unref();
      },
    );
  }

  private async exchangeAuthorizationCode(
    metadata: OAuthAuthorizationServerMetadata,
    oauthClientId: string,
    code: string,
    codeVerifier: string,
    redirectUri: string,
  ): Promise<string> {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: oauthClientId,
      code_verifier: codeVerifier,
      redirect_uri: redirectUri,
    });
    const res = await fetch(metadata.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(10_000),
    });
    const payload: unknown = await res.json().catch(() => null);
    const record =
      typeof payload === "object" && payload !== null
        ? (payload as Record<string, unknown>)
        : null;
    const accessToken =
      record && typeof record.access_token === "string"
        ? record.access_token
        : undefined;
    if (!res.ok || !accessToken) {
      const detail =
        record && typeof record.error === "string"
          ? record.error
          : `HTTP ${res.status}`;
      throw new Error(`token exchange failed: ${detail}`);
    }
    return accessToken;
  }

  /**
   * Returns a valid access token, running the device authorization flow if needed.
   */
  async getAccessToken(): Promise<string> {
    // Non-interactive auth: a pre-created Kaneo API key (KANEO_API_KEY) is sent
    // as a Bearer token, which the REST API already accepts. This skips the
    // device flow so the MCP server works in headless/Docker environments.
    if (this.apiKey) {
      return this.apiKey;
    }

    if (this.activeGetAccessTokenPromise) {
      return await this.activeGetAccessTokenPromise;
    }

    this.activeGetAccessTokenPromise = (async () => {
      const cached = await loadCredentials();
      // Cleared below on invalid tokens; kept here so a fresh OAuth login
      // can reuse the persisted registered client instead of re-registering.
      let persistedOAuthClientId = cached?.oauthClientId;
      if (
        cached &&
        cached.baseUrl === this.baseUrl &&
        cached.clientId === this.clientId &&
        cached.accessToken
      ) {
        const validation = await this.validateAccessToken(cached.accessToken);
        // Fail-open for "unknown": validateAccessToken returns "unknown" on transient HTTP/network
        // errors or ambiguous responses. Treating "unknown" like "valid" avoids clearToken() and a full
        // device re-auth so flaky connectivity does not wipe cached.accessToken; only "invalid" forces
        // a fresh login. Tests should cover both unknown and invalid paths.
        if (validation === "valid" || validation === "unknown") {
          return cached.accessToken;
        }
        await this.clearToken();
        persistedOAuthClientId = undefined;
      }

      if (!this.forceDeviceFlow) {
        const discovered = await discoverAuthorizationServer(this.baseUrl);
        if (discovered.status === "available") {
          this.log(
            `OAuth discovery: authorization server at ${discovered.metadata.issuer}; starting authorization-code flow.`,
          );
          try {
            const { accessToken, oauthClientId } =
              await this.runAuthorizationCodeFlow(
                discovered.metadata,
                persistedOAuthClientId,
              );
            await saveCredentials({
              version: 1,
              baseUrl: this.baseUrl,
              clientId: this.clientId,
              accessToken,
              oauthClientId,
            });
            return accessToken;
          } catch (error: unknown) {
            this.log(
              `OAuth authorization-code flow failed (${error instanceof Error ? error.message : String(error)}); falling back to device flow.`,
            );
          }
        } else {
          this.log(
            `OAuth discovery unavailable (${discovered.reason}); falling back to device flow.`,
          );
        }
      }

      const code = await requestDeviceCode(this.baseUrl, this.clientId);
      const verifyUrl = code.verification_uri_complete || code.verification_uri;
      this.log(
        `Open ${verifyUrl} and approve this device. User code: ${code.user_code}`,
      );

      try {
        await open(verifyUrl);
      } catch {
        this.log("Could not open a browser automatically; use the URL above.");
      }

      const accessToken = await pollDeviceAccessToken(
        this.baseUrl,
        this.clientId,
        code.device_code,
        code.interval,
        { log: (m) => this.log(m) },
      );

      const toStore: StoredCredentials = {
        version: 1,
        baseUrl: this.baseUrl,
        clientId: this.clientId,
        accessToken,
      };
      await saveCredentials(toStore);
      return accessToken;
    })();

    try {
      return await this.activeGetAccessTokenPromise;
    } finally {
      this.activeGetAccessTokenPromise = undefined;
    }
  }
}
