import { describe, expect, it, vi } from "vite-plus/test";
import {
  discoverPluginTools,
  discoverPluginToolsAcrossWorkspaces,
  parseWorkspaceIds,
  pluginToolPrefix,
  registerPluginTools,
} from "./plugin-tools.js";

type RegisteredTool = {
  name: string;
  config: { inputSchema?: { safeParse: (v: unknown) => unknown } };
  handler: (args: unknown) => Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }>;
};

function createServerMock() {
  const tools = new Map<string, RegisteredTool>();
  return {
    server: {
      registerTool: vi.fn(
        (
          name: string,
          config: RegisteredTool["config"],
          handler: RegisteredTool["handler"],
        ) => {
          tools.set(name, { name, config, handler });
        },
      ),
    },
    tools,
  };
}

function createClientMock() {
  const calls: { path: string; init?: RequestInit }[] = [];
  const json = vi.fn(async (path: string, init?: RequestInit) => {
    calls.push({ path, init });
    if (path.startsWith("/api/plugins?")) {
      return [
        { id: "kaneo-plugin-outline", name: "Outline", enabled: true },
        { id: "kaneo-plugin-lead-ops", name: "Lead Ops", enabled: true },
        { id: "kaneo-plugin-off", name: "Off", enabled: false },
      ];
    }
    if (path === "/api/plugins/kaneo-plugin-outline/mcp/tools") {
      return {
        tools: [
          {
            name: "search_docs",
            description: "Search the Outline wiki.",
            inputSchema: {
              type: "object",
              properties: { query: { type: "string" } },
              required: ["query"],
            },
          },
        ],
      };
    }
    if (path === "/api/plugins/kaneo-plugin-lead-ops/projects/p1/mcp/tools") {
      return {
        tools: [
          {
            name: "audit_slice",
            description: "Record an audit verdict.",
            inputSchema: {
              type: "object",
              properties: {
                sliceId: { type: "string" },
                verdict: { type: "string", enum: ["pass", "fail"] },
              },
              required: ["sliceId", "verdict"],
            },
          },
        ],
      };
    }
    if (path.endsWith("/mcp/tools/call")) {
      return { ok: true };
    }
    throw new Error(`Not found: ${path}`);
  });
  return { client: { json }, calls };
}

describe("pluginToolPrefix", () => {
  it("strips the kaneo-plugin- prefix and snake-cases dashes", () => {
    expect(pluginToolPrefix("kaneo-plugin-outline")).toBe("outline");
    expect(pluginToolPrefix("kaneo-plugin-lead-ops")).toBe("lead_ops");
    expect(pluginToolPrefix("mcp-bridge")).toBe("mcp_bridge");
  });
});

describe("discoverPluginTools", () => {
  it("probes only enabled plugins and skips ones without the convention", async () => {
    const { client, calls } = createClientMock();
    // Outline only advertises at its root in this mock; project-scoped
    // discovery succeeds for lead-ops.
    const discoveries = await discoverPluginTools(client, {
      workspaceId: "ws-1",
      projectId: "p1",
    });
    expect(discoveries.map((d) => d.pluginId)).toEqual([
      "kaneo-plugin-lead-ops",
    ]);
    expect(discoveries[0]).toMatchObject({
      pluginName: "Lead Ops",
      prefix: "lead_ops",
    });
    expect(
      calls.some((c) => c.path.includes("/api/plugins/kaneo-plugin-off/")),
    ).toBe(false);
  });
});

describe("parseWorkspaceIds", () => {
  it("handles array and wrapped payloads, dedupes", () => {
    expect(parseWorkspaceIds([{ id: "ws-1" }, { id: "ws-2" }])).toEqual([
      "ws-1",
      "ws-2",
    ]);
    expect(
      parseWorkspaceIds({ data: [{ id: "ws-1" }, { id: "ws-1" }] }),
    ).toEqual(["ws-1"]);
    expect(parseWorkspaceIds({ nope: true })).toEqual([]);
    expect(parseWorkspaceIds(null)).toEqual([]);
  });
});

describe("discoverPluginToolsAcrossWorkspaces", () => {
  it("enumerates accessible workspaces when none is pinned", async () => {
    const { client, calls } = createClientMock();
    // Wrap the mock so organization/list resolves.
    const wrapped = {
      json: vi.fn(async (path: string, init?: RequestInit) => {
        if (path === "/api/auth/organization/list") {
          return [{ id: "ws-1" }, { id: "ws-2" }];
        }
        return client.json(path, init);
      }),
    };
    const discoveries = await discoverPluginToolsAcrossWorkspaces(
      wrapped as never,
      { projectId: "p1" },
    );
    // Lead Ops found once (deduped across the two mock workspaces).
    expect(discoveries.map((d) => d.pluginId)).toEqual([
      "kaneo-plugin-lead-ops",
    ]);
    expect(discoveries[0]?.workspaceId).toBe("ws-1");
    expect(
      calls.some((c) => c.path.startsWith("/api/plugins?workspaceId=ws-2")),
    ).toBe(true);
  });

  it("uses the pinned workspace without listing organizations", async () => {
    const { client } = createClientMock();
    const discoveries = await discoverPluginToolsAcrossWorkspaces(
      client as never,
      { workspaceId: "ws-1", projectId: "p1" },
    );
    expect(discoveries.map((d) => d.pluginId)).toEqual([
      "kaneo-plugin-lead-ops",
    ]);
    expect(client.json).not.toHaveBeenCalledWith(
      "/api/auth/organization/list",
      expect.anything(),
    );
  });
});

describe("registerPluginTools", () => {
  it("registers namespaced root-level tools that proxy to tools/call", async () => {
    const { server, tools } = createServerMock();
    const { client, calls } = createClientMock();

    const registered = await registerPluginTools(
      server as never,
      client as never,
      { workspaceId: "ws-1", projectId: "p1" },
    );

    expect(registered).toEqual(["lead_ops_audit_slice"]);
    const tool = tools.get("lead_ops_audit_slice");
    expect(tool).toBeDefined();
    // Advertised JSON schema became a working validator.
    expect(
      tool!.config.inputSchema?.safeParse({
        sliceId: "s1",
        verdict: "pass",
      }),
    ).toMatchObject({ success: true });
    expect(
      tool!.config.inputSchema?.safeParse({ sliceId: "s1" }),
    ).toMatchObject({ success: false });

    const result = await tool!.handler({ sliceId: "s1", verdict: "pass" });
    expect(result.isError).toBeFalsy();
    const call = calls.find((c) => c.path.endsWith("/mcp/tools/call"));
    expect(call?.path).toBe(
      "/api/plugins/kaneo-plugin-lead-ops/projects/p1/mcp/tools/call",
    );
    expect(JSON.parse(String(call?.init?.body))).toEqual({
      name: "audit_slice",
      arguments: { sliceId: "s1", verdict: "pass" },
    });
  });

  it("supports root-scoped discovery without a project", async () => {
    const { server, tools } = createServerMock();
    const { client } = createClientMock();
    const registered = await registerPluginTools(
      server as never,
      client as never,
      { workspaceId: "ws-1" },
    );
    // Outline advertises at root in the mock; lead-ops is project-scoped
    // there, so it 404s at root and is skipped.
    expect(registered).toEqual(["outline_search_docs"]);
    expect(tools.has("outline_search_docs")).toBe(true);
  });

  it("supports explicit nested paths (task-scoped plugins)", async () => {
    const { server } = createServerMock();
    const calls: string[] = [];
    const client = {
      json: vi.fn(async (path: string) => {
        calls.push(path);
        if (path.startsWith("/api/plugins?")) {
          return [{ id: "kaneo-plugin-outline", enabled: true }];
        }
        if (
          path ===
          "/api/plugins/kaneo-plugin-outline/projects/p1/tasks/t1/mcp/tools"
        ) {
          return {
            tools: [
              {
                name: "list_links",
                inputSchema: { type: "object", properties: {} },
              },
            ],
          };
        }
        throw new Error("Not found");
      }),
    };
    const registered = await registerPluginTools(
      server as never,
      client as never,
      {
        workspaceId: "ws-1",
        path: "/projects/p1/tasks/t1",
      },
    );
    expect(registered).toEqual(["outline_list_links"]);
    expect(calls.some((c) => c.includes("/tasks/t1/mcp/tools"))).toBe(true);
  });
});
