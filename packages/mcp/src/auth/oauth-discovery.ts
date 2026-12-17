import { createHash, randomBytes } from "node:crypto";

export type OAuthAuthorizationServerMetadata = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  response_types_supported?: string[];
  grant_types_supported?: string[];
  code_challenge_methods_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
};

export type OAuthDiscoveryResult =
  | { status: "available"; metadata: OAuthAuthorizationServerMetadata }
  | { status: "unavailable"; reason: string };

const REQUEST_TIMEOUT_MS = 10_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringField(
  record: Record<string, unknown>,
  key: string,
): string | undefined {
  const value = record[key];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

export function parseAuthorizationServerMetadata(
  payload: unknown,
): OAuthAuthorizationServerMetadata | null {
  if (!isRecord(payload)) return null;
  const issuer = stringField(payload, "issuer");
  const authorizationEndpoint = stringField(payload, "authorization_endpoint");
  const tokenEndpoint = stringField(payload, "token_endpoint");
  if (!issuer || !authorizationEndpoint || !tokenEndpoint) return null;
  const metadata: OAuthAuthorizationServerMetadata = {
    issuer,
    authorization_endpoint: authorizationEndpoint,
    token_endpoint: tokenEndpoint,
  };
  const registration = stringField(payload, "registration_endpoint");
  if (registration) metadata.registration_endpoint = registration;
  for (const key of [
    "response_types_supported",
    "grant_types_supported",
    "code_challenge_methods_supported",
    "token_endpoint_auth_methods_supported",
  ] as const) {
    const value = payload[key];
    if (Array.isArray(value)) {
      metadata[key] = value.filter(
        (item): item is string => typeof item === "string",
      );
    }
  }
  return metadata;
}

export function supportsAuthorizationCodePkce(
  metadata: OAuthAuthorizationServerMetadata,
): boolean {
  const grants = metadata.grant_types_supported;
  const challenges = metadata.code_challenge_methods_supported;
  return (
    (!grants || grants.includes("authorization_code")) &&
    challenges !== undefined &&
    challenges.includes("S256")
  );
}

/**
 * RFC 8414 discovery against a Kaneo origin. The native MCP server mounts
 * its authorization-server metadata at `/.well-known/oauth-authorization-server/api`
 * (issuer `<origin>/api`), so probe that path first, then the root and
 * issuer-inserted variants for other deployments.
 */
export async function discoverAuthorizationServer(
  baseUrl: string,
  fetchFn: typeof fetch = fetch,
): Promise<OAuthDiscoveryResult> {
  const origin = baseUrl.replace(/\/+$/, "");
  const candidates = [
    `${origin}/.well-known/oauth-authorization-server/api`,
    `${origin}/.well-known/oauth-authorization-server`,
    `${origin}/api/.well-known/oauth-authorization-server`,
  ];
  let lastReason = "no metadata endpoint";
  for (const url of candidates) {
    let res: Response;
    try {
      res = await fetchFn(url, {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (error) {
      lastReason = error instanceof Error ? error.message : String(error);
      continue;
    }
    if (!res.ok) {
      lastReason = `HTTP ${res.status} at ${url}`;
      continue;
    }
    const payload: unknown = await res.json().catch(() => null);
    const metadata = parseAuthorizationServerMetadata(payload);
    if (!metadata) {
      lastReason = `malformed metadata at ${url}`;
      continue;
    }
    if (!supportsAuthorizationCodePkce(metadata)) {
      lastReason = `authorization_code+PKCE(S256) not advertised at ${url}`;
      continue;
    }
    return { status: "available", metadata };
  }
  return { status: "unavailable", reason: lastReason };
}

export function base64UrlEncode(bytes: Buffer): string {
  return bytes
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

export function createPkcePair(): {
  codeVerifier: string;
  codeChallenge: string;
} {
  const codeVerifier = base64UrlEncode(randomBytes(32));
  const codeChallenge = base64UrlEncode(
    createHash("sha256").update(codeVerifier).digest(),
  );
  return { codeVerifier, codeChallenge };
}

export type ClientRegistration = {
  clientId: string;
  redirectUris: string[];
};

/**
 * RFC 7591 dynamic client registration. Kaneo's authorize endpoint only
 * accepts clients it has registered (random UUID ids); the static
 * `client_id` used for the device flow is rejected with `invalid_client`.
 */
export async function registerOAuthClient(
  metadata: OAuthAuthorizationServerMetadata,
  redirectUri: string,
  clientName: string,
  fetchFn: typeof fetch = fetch,
): Promise<ClientRegistration> {
  const registrationEndpoint = metadata.registration_endpoint;
  if (!registrationEndpoint) {
    throw new Error("authorization server has no registration_endpoint");
  }
  const res = await fetchFn(registrationEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      redirect_uris: [redirectUri],
      client_name: clientName,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code"],
      response_types: ["code"],
    }),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const payload: unknown = await res.json().catch(() => null);
  const record = isRecord(payload) ? payload : null;
  const clientId = record ? stringField(record, "client_id") : undefined;
  if (!res.ok || !clientId) {
    const detail =
      record && typeof record.error === "string"
        ? record.error
        : `HTTP ${res.status}`;
    throw new Error(`client registration failed: ${detail}`);
  }
  const uris =
    record && Array.isArray(record.redirect_uris)
      ? record.redirect_uris.filter(
          (item): item is string => typeof item === "string",
        )
      : [redirectUri];
  return { clientId, redirectUris: uris };
}
