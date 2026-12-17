import { createRequire } from "node:module";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AuthService } from "./auth/auth-service.js";
import { KaneoClient } from "./kaneo/client.js";
import {
  registerPluginTools,
  schedulePluginToolRediscovery,
} from "./tools/plugin-tools.js";
import { registerTools } from "./tools/register.js";
import { normalizeBaseUrl } from "./utils/normalize-base-url.js";

const require = createRequire(import.meta.url);
const { version: packageVersion } = require("../package.json") as {
  version: string;
};

export function createMcpServer(): McpServer {
  const baseUrl = normalizeBaseUrl(
    process.env.KANEO_API_URL || "http://localhost:1337",
  );
  const clientId = process.env.KANEO_MCP_CLIENT_ID || "kaneo-mcp";
  const apiKey = process.env.KANEO_API_KEY || undefined;
  const forceDeviceFlow = process.env.KANEO_AUTH_FORCE_DEVICE_FLOW === "true";
  const redirectPort = Number(process.env.KANEO_OAUTH_REDIRECT_PORT || 0);
  const auth = new AuthService({
    baseUrl,
    clientId,
    apiKey,
    forceDeviceFlow,
    redirectPort: Number.isFinite(redirectPort) ? redirectPort : 0,
  });
  const client = new KaneoClient({ baseUrl, auth });
  const server = new McpServer({
    name: "kaneo-mcp",
    version: packageVersion,
  });
  registerTools(server, { client });

  // Root-level plugin tools: enabled plugins advertising MCP tools are
  // probed at startup and registered directly (e.g. outline_search_docs).
  // Discovery defaults to every accessible workspace; pin one with
  // KANEO_PLUGIN_WORKSPACE_ID, and narrow scope with
  // KANEO_PLUGIN_PROJECT_ID / KANEO_PLUGIN_PATH. Discovery is best-effort
  // and never blocks serving core tools.
  const pluginWorkspaceId = process.env.KANEO_PLUGIN_WORKSPACE_ID || undefined;
  const pluginProjectId = process.env.KANEO_PLUGIN_PROJECT_ID || undefined;
  const pluginPath = process.env.KANEO_PLUGIN_PATH || undefined;
  const pluginOptions = {
    ...(pluginWorkspaceId ? { workspaceId: pluginWorkspaceId } : {}),
    ...(pluginProjectId ? { projectId: pluginProjectId } : {}),
    ...(pluginPath ? { path: pluginPath } : {}),
  };
  const alreadyRegistered = new Set<string>();
  registerPluginTools(server, client, {
    ...pluginOptions,
    alreadyRegistered,
  })
    .then(() => {
      // Plugin discovery can race auth/device-flow at startup; retry
      // once in the background and notify clients if tools appear late.
      schedulePluginToolRediscovery(server, client, {
        ...pluginOptions,
        alreadyRegistered,
      });
    })
    .catch((error: unknown) => {
      console.error(
        `[kaneo-mcp] plugin tool discovery failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      schedulePluginToolRediscovery(server, client, {
        ...pluginOptions,
        alreadyRegistered,
      });
    });

  return server;
}
