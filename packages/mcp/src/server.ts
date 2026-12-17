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
  const auth = new AuthService({ baseUrl, clientId, apiKey });
  const client = new KaneoClient({ baseUrl, auth });
  const server = new McpServer({
    name: "kaneo-mcp",
    version: packageVersion,
  });
  registerTools(server, { client });

  // Root-level plugin tools: when a workspace/project/path scope is
  // configured, probe enabled plugins for advertised MCP tools and register
  // them directly (e.g. outline_search_docs). Discovery is best-effort at
  // startup and never blocks serving core tools.
  const pluginWorkspaceId = process.env.KANEO_PLUGIN_WORKSPACE_ID || undefined;
  const pluginProjectId = process.env.KANEO_PLUGIN_PROJECT_ID || undefined;
  const pluginPath = process.env.KANEO_PLUGIN_PATH || undefined;
  if (pluginWorkspaceId) {
    const pluginOptions = {
      workspaceId: pluginWorkspaceId,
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
        schedulePluginToolRediscovery(server, client, pluginOptions);
      });
  }

  return server;
}
