import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { errorResult, textResult } from "../utils/mcp-result.js";
import type { ToolClient, ToolRegistrar } from "./register.js";

export type PluginToolClient = Pick<ToolClient, "json">;

export type AdvertisedTool = {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
};

export type PluginDiscovery = {
  pluginId: string;
  pluginName: string;
  prefix: string;
  workspaceId: string;
  path?: string;
  tools: AdvertisedTool[];
};

export type PluginToolsOptions = {
  workspaceId?: string;
  projectId?: string;
  path?: string;
};

const MAX_TOOLS_PER_PLUGIN = 100;
const MAX_DESCRIPTION_LENGTH = 1000;
const MAX_NAME_LENGTH = 128;
const PLUGIN_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/;

/**
 * Derives the root-level tool-name prefix for a plugin by stripping the
 * common `kaneo-plugin-` package prefix, e.g. `kaneo-plugin-outline` ->
 * `outline`, `kaneo-plugin-lead-ops` -> `lead_ops`.
 */
export function pluginToolPrefix(pluginId: string): string {
  const base = pluginId.startsWith("kaneo-plugin-")
    ? pluginId.slice("kaneo-plugin-".length)
    : pluginId;
  return base.replace(/-+/g, "_");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sanitizeTools(payload: unknown): AdvertisedTool[] {
  let list: unknown[] = [];
  if (Array.isArray(payload)) {
    list = payload;
  } else if (isRecord(payload) && Array.isArray(payload.tools)) {
    list = payload.tools;
  }
  const tools: AdvertisedTool[] = [];
  for (const item of list.slice(0, MAX_TOOLS_PER_PLUGIN)) {
    if (!isRecord(item) || typeof item.name !== "string") continue;
    const name = item.name.trim().slice(0, MAX_NAME_LENGTH);
    if (!name) continue;
    const schema =
      isRecord(item.inputSchema) &&
      item.inputSchema.type === "object" &&
      isRecord(item.inputSchema.properties)
        ? item.inputSchema
        : { type: "object", properties: {} };
    tools.push({
      name,
      description:
        typeof item.description === "string"
          ? item.description.slice(0, MAX_DESCRIPTION_LENGTH)
          : "",
      inputSchema: schema as Record<string, unknown>,
    });
  }
  return tools;
}

function pluginListSchema() {
  return z.object({
    id: z.string(),
    enabled: z.boolean().optional(),
    name: z.string().optional(),
    workspace: z
      .object({ enabled: z.boolean().optional() })
      .passthrough()
      .optional(),
  });
}

const workspaceListSchema = z.array(z.object({ id: z.string() }).passthrough());

export function parseWorkspaceIds(payload: unknown): string[] {
  const list = Array.isArray(payload)
    ? payload
    : isRecord(payload) && Array.isArray(payload.data)
      ? payload.data
      : isRecord(payload) && Array.isArray(payload.workspaces)
        ? payload.workspaces
        : isRecord(payload) && Array.isArray(payload.organizations)
          ? payload.organizations
          : [];
  const parsed = workspaceListSchema.safeParse(list);
  if (!parsed.success) return [];
  const ids: string[] = [];
  for (const item of parsed.data) {
    if (item.id && !ids.includes(item.id)) ids.push(item.id);
  }
  return ids;
}

async function listAccessibleWorkspaceIds(
  client: PluginToolClient,
): Promise<string[]> {
  const payload = await client.json("/api/auth/organization/list", {
    method: "GET",
  });
  return parseWorkspaceIds(payload);
}

function parseEnabledPlugins(payload: unknown): {
  id: string;
  name: string;
}[] {
  const list = Array.isArray(payload)
    ? payload
    : isRecord(payload) && Array.isArray(payload.plugins)
      ? payload.plugins
      : isRecord(payload) && Array.isArray(payload.data)
        ? payload.data
        : [];
  const schema = z.array(pluginListSchema());
  const parsed = schema.safeParse(list);
  if (!parsed.success) return [];
  return parsed.data
    .filter(
      (plugin) => plugin.enabled === true || plugin.workspace?.enabled === true,
    )
    .map((plugin) => ({
      id: plugin.id,
      name: plugin.name ?? plugin.id,
    }));
}

export type PluginToolsScheduler = {
  setTimeout: (fn: () => void, ms: number) => unknown;
  clearTimeout: (handle: unknown) => void;
};

const defaultScheduler: PluginToolsScheduler = {
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (handle) =>
    clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/**
 * Schedules a background re-discovery sweep: the first attempt may run
 * before the API can authenticate the discovery call (e.g. device flow
 * still pending), so the sweep retries once and notifies clients via
 * tools/list_changed when the server supports it.
 */
export function schedulePluginToolRediscovery(
  server: {
    sendToolListChanged?: () => Promise<void> | void;
  },
  client: PluginToolClient,
  options: RegisterPluginToolsOptions,
  scheduler: PluginToolsScheduler = defaultScheduler,
): () => void {
  let cancelled = false;
  const registrar = server as unknown as ToolRegistrar;
  const handle = scheduler.setTimeout(() => {
    if (cancelled) return;
    registerPluginTools(registrar, client, options)
      .then(async (registered) => {
        if (cancelled || registered.length === 0) return;
        const notify = server.sendToolListChanged;
        if (typeof notify === "function") {
          await notify.call(server);
        }
      })
      .catch((error: unknown) => {
        console.error(
          `[kaneo-mcp] plugin tool re-discovery failed: ${error instanceof Error ? error.message : String(error)}`,
        );
      });
  }, REDISCOVERY_DELAY_MS);
  return () => {
    cancelled = true;
    scheduler.clearTimeout(handle);
  };
}

function assertSafeBasePath(path: string): string {
  if (
    !path.startsWith("/") ||
    path.startsWith("//") ||
    path.includes("..") ||
    path.includes("\\") ||
    [...path].some((char) => {
      const code = char.charCodeAt(0);
      return code <= 32 || code === 127;
    })
  ) {
    throw new Error(`Invalid plugin tool path: ${path}`);
  }
  return path.replace(/\/+$/, "");
}

function basePathFor(pluginId: string, options: PluginToolsOptions): string {
  const root = `/api/plugins/${pluginId}`;
  if (options.path) return `${root}${assertSafeBasePath(options.path)}`;
  if (options.projectId) {
    return `${root}/projects/${encodeURIComponent(options.projectId)}`;
  }
  return root;
}

function toolSchemaFromAdvertised(tool: AdvertisedTool): z.ZodObject {
  try {
    const schema = z.fromJSONSchema(tool.inputSchema as never) as z.ZodObject;
    return typeof schema.safeParse === "function" ? schema : z.object({});
  } catch {
    return z.object({});
  }
}

async function fetchAdvertisedTools(
  client: PluginToolClient,
  pluginId: string,
  options: PluginToolsOptions,
): Promise<AdvertisedTool[]> {
  const payload = await client.json(
    `${basePathFor(pluginId, options)}/mcp/tools`,
    { method: "GET" },
  );
  return sanitizeTools(payload);
}

/**
 * Lists enabled plugins in a workspace and probes each one for advertised
 * MCP tools via the discovery convention. Plugins without the convention
 * (404/error) are skipped silently.
 */
export async function discoverPluginTools(
  client: PluginToolClient,
  options: PluginToolsOptions & { workspaceId: string },
): Promise<PluginDiscovery[]> {
  console.error(
    `[kaneo-mcp] plugin discovery: listing plugins for workspace ${options.workspaceId}`,
  );
  const payload = await client.json(
    `/api/plugins?workspaceId=${encodeURIComponent(options.workspaceId)}`,
    { method: "GET" },
  );
  console.error(
    `[kaneo-mcp] plugin discovery: list payload type=${Array.isArray(payload) ? "array" : typeof payload}`,
  );
  const enabled = parseEnabledPlugins(payload);
  const discoveries: PluginDiscovery[] = [];
  for (const plugin of enabled) {
    if (!PLUGIN_ID_PATTERN.test(plugin.id)) continue;
    console.error(`[kaneo-mcp] plugin discovery: probing ${plugin.id}`);
    try {
      const tools = await fetchAdvertisedTools(client, plugin.id, options);
      console.error(
        `[kaneo-mcp] plugin discovery: ${plugin.id} -> ${tools.length} tools`,
      );
      if (tools.length === 0) continue;
      discoveries.push({
        pluginId: plugin.id,
        pluginName: plugin.name,
        prefix: pluginToolPrefix(plugin.id),
        workspaceId: options.workspaceId,
        ...(options.path ? { path: options.path } : {}),
        tools,
      });
    } catch {
      // Plugin does not implement the discovery convention; skip it.
    }
  }
  return discoveries;
}

/**
 * Discovers plugin tools across workspaces. With no explicit workspaceId,
 * enumerates every workspace the signed-in user can access (same endpoint
 * as the core `list_workspaces` tool) and probes each one, deduping by
 * root tool name.
 */
export async function discoverPluginToolsAcrossWorkspaces(
  client: PluginToolClient,
  options: PluginToolsOptions & { workspaceId?: string },
): Promise<PluginDiscovery[]> {
  let workspaceIds: string[] = [];
  if (options.workspaceId) {
    workspaceIds = [options.workspaceId];
  } else {
    workspaceIds = await listAccessibleWorkspaceIds(client);
    if (workspaceIds.length === 0) {
      console.error(
        "[kaneo-mcp] plugin discovery: no accessible workspaces to probe",
      );
      return [];
    }
  }

  const discoveries: PluginDiscovery[] = [];
  const seenPlugins = new Set<string>();
  for (const workspaceId of workspaceIds) {
    const found = await discoverPluginTools(client, {
      ...options,
      workspaceId,
    });
    for (const discovery of found) {
      const key = `${discovery.pluginId}\u0000${discovery.path ?? ""}`;
      if (seenPlugins.has(key)) continue;
      seenPlugins.add(key);
      discoveries.push(discovery);
    }
  }
  return discoveries;
}

/** Delay before a background re-discovery sweep (ms). */
export const REDISCOVERY_DELAY_MS = 2_000;

function runTool(fn: () => Promise<unknown>): Promise<CallToolResult> {
  return fn()
    .then((data) => textResult(data))
    .catch((e: unknown) =>
      errorResult(e instanceof Error ? e.message : String(e)),
    );
}

export type RegisterPluginToolsOptions = PluginToolsOptions & {
  /** Optional: pin discovery to one workspace. Omit to probe every
   * workspace the signed-in user can access. */
  workspaceId?: string;
  /** Extra base paths to probe per plugin (e.g. task-scoped paths). */
  paths?: string[];
  /** Root names already registered by an earlier sweep (mutated in place). */
  alreadyRegistered?: Set<string>;
};

/**
 * Registers each plugin's advertised tools directly on the MCP server at
 * root level, namespaced as `<prefix>_<tool>` (e.g. `outline_search_docs`,
 * `lead_ops_audit_slice`). Each tool is a thin typed proxy to the plugin's
 * tools/call endpoint. Returns the registered tool names.
 */
export async function registerPluginTools(
  server: ToolRegistrar,
  client: PluginToolClient,
  options: RegisterPluginToolsOptions,
): Promise<string[]> {
  const { paths, alreadyRegistered: _already, workspaceId } = options;
  void _already;
  // Probe the configured scope, plus explicit nested paths. Scopes are
  // built explicitly so a path override never leaks into the project sweep.
  const scopes: PluginToolsOptions[] = [
    {
      ...(options.projectId ? { projectId: options.projectId } : {}),
      ...(options.path ? { path: options.path } : {}),
    },
  ];
  if (options.path && options.projectId) {
    scopes.push({ projectId: options.projectId });
  }
  for (const path of paths ?? []) {
    scopes.push({ path });
  }
  const discoveries: PluginDiscovery[] = [];
  for (const scope of scopes) {
    discoveries.push(
      ...(await discoverPluginToolsAcrossWorkspaces(client, {
        ...(workspaceId ? { workspaceId } : {}),
        ...scope,
      })),
    );
  }
  const registered: string[] = [];
  const taken = options.alreadyRegistered ?? new Set<string>();

  for (const discovery of discoveries) {
    for (const tool of discovery.tools) {
      const rootName = `${discovery.prefix}_${tool.name}`;
      if (taken.has(rootName)) continue;
      taken.add(rootName);
      const base = basePathFor(discovery.pluginId, {
        ...(options.projectId ? { projectId: options.projectId } : {}),
        path: discovery.path,
      });
      server.registerTool(
        rootName,
        {
          description: tool.description
            ? `${tool.description} [${discovery.pluginName}]`
            : `Call ${tool.name} on plugin ${discovery.pluginName}`,
          inputSchema: toolSchemaFromAdvertised(tool),
        },
        async (args: unknown) =>
          runTool(() =>
            client.json(`${base}/mcp/tools/call`, {
              method: "POST",
              body: JSON.stringify({ name: tool.name, arguments: args ?? {} }),
            }),
          ),
      );
      registered.push(rootName);
    }
  }
  return registered;
}
