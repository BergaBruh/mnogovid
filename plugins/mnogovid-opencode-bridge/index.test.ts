import { describe, expect, test } from "bun:test"
import { resolve } from "node:path"
import plugin from "./index.ts"
import { loadMnogovidAssets, mapPermissions, parseFrontmatter, resolvePluginsRoot } from "./loader.ts"

const repoPluginsRoot = resolve(import.meta.dir, "..")

function createFakeContext(options: Record<string, unknown> = {}) {
  const mcpServers = new Map<string, Record<string, unknown>>()
  const agents = new Map<string, Record<string, unknown>>()
  const commands: Array<{
    name: string
    description?: string
    execute: (input: {
      sessionID: string
      prompt: Record<string, unknown> & { text?: string }
      delivery: "steer" | "queue"
    }) => Promise<void>
  }> = []
  const skills = new Map<string, Record<string, unknown>>()
  const prompts: Array<Record<string, unknown>> = []
  const disposed: string[] = []

  const makeReg = (label: string) => ({
    async dispose() {
      disposed.push(label)
    },
  })

  return {
    mcpServers,
    agents,
    commands,
    skills,
    prompts,
    disposed,
    ctx: {
      options,
      mcp: {
        async transform(cb: (editor: any) => void) {
          cb({
            get: (name: string) => mcpServers.get(name),
            set: (name: string, config: Record<string, unknown>) => mcpServers.set(name, config),
          })
          return makeReg("mcp")
        },
      },
      agent: {
        async transform(cb: (editor: any) => void) {
          cb({
            get: (id: string) => agents.get(id),
            update: (id: string, update: (agent: Record<string, unknown>) => void) => {
              const target = agents.get(id) ?? {
                id,
                name: id,
                request: { settings: {}, headers: {}, body: {} },
                mode: "subagent",
                hidden: false,
                permissions: [{ action: "*", resource: "*", effect: "allow" }],
              }
              update(target)
              agents.set(id, target)
            },
          })
          return makeReg("agent")
        },
      },
      command: {
        async transform(cb: (editor: any) => void) {
          cb({
            add: (def: any) => commands.push(def),
          })
          return makeReg("command")
        },
      },
      skill: {
        async transform(cb: (editor: any) => void) {
          cb({
            get: (id: string) => skills.get(id),
            add: (skill: Record<string, unknown>) => skills.set(String(skill.id), skill),
          })
          return makeReg("skill")
        },
      },
      session: {
        async prompt(input: Record<string, unknown>) {
          prompts.push(input)
        },
      },
    },
  }
}

describe("mnogovid OpenCode v2 plugin", () => {
  test("parseFrontmatter parses scalars and nested permission map", () => {
    const parsed = parseFrontmatter(`---
description: "Run checks"
mode: subagent
permission:
  edit: deny
  bash: ask
  webfetch: deny
---

# Heading
Body line`)

    expect(parsed.meta).toEqual({
      description: "Run checks",
      mode: "subagent",
      permission: {
        edit: "deny",
        bash: "ask",
        webfetch: "deny",
      },
    })
    expect(parsed.body).toBe("# Heading\nBody line")
  })

  test("mapPermissions aliases bash to shell and drops invalid effects", () => {
    expect(
      mapPermissions({
        edit: "deny",
        bash: "ask",
        webfetch: "invalid",
        websearch: "deny",
      }),
    ).toEqual([
      { action: "edit", resource: "*", effect: "deny" },
      { action: "shell", resource: "*", effect: "ask" },
      { action: "websearch", resource: "*", effect: "deny" },
    ])
  })

  test("resolvePluginsRoot defaults relative to module URL, not ~/Documents", () => {
    expect(resolvePluginsRoot(import.meta.url, undefined, "")).toBe(repoPluginsRoot)
    expect(resolvePluginsRoot(import.meta.url, "/tmp/custom-plugins", "/tmp/env-plugins")).toBe("/tmp/custom-plugins")
    expect(resolvePluginsRoot(import.meta.url, undefined, "/tmp/env-plugins")).toBe("/tmp/env-plugins")
  })

  test("loadMnogovidAssets loads servers, agents, commands, and skills from this repo", () => {
    const assets = loadMnogovidAssets(repoPluginsRoot)

    expect(assets.servers.map((s) => s.name)).toEqual(["mnogovid-code-scanner", "mnogovid-system-scanner"])
    expect(assets.agents.map((a) => a.id)).toEqual([
      "security-orchestrator",
      "security-triage",
      "system-drift-analyst",
      "system-hardening-advisor",
      "system-orchestrator",
      "system-triage",
    ])
    expect(assets.commands.map((c) => c.name)).toEqual([
      "security-scan",
      "system-drift",
      "system-hardening",
      "system-scan",
      "system-verify-fix",
    ])
    expect(assets.skills.length).toBe(12)
    expect(assets.skills.map((s) => s.id)).toContain("security-scan")
    expect(assets.skills.map((s) => s.id)).toContain("system-scan")
    for (const skill of assets.skills) {
      expect(skill.description?.length ?? 0).toBeGreaterThan(0)
      expect(skill.content.length).toBeGreaterThan(0)
    }
  })

  test("setup registers native MCP servers, agents, commands, skills and disposes cleanly", async () => {
    const fake = createFakeContext({ python: "python3" })
    const cleanup = await plugin.setup(fake.ctx)

    expect(plugin.id).toBe("mnogovid")
    expect(fake.mcpServers.get("mnogovid-code-scanner")).toEqual({
      type: "local",
      command: ["python3", `${repoPluginsRoot}/mnogovid-code-scanner/scripts/security_mcp.py`],
      protocol: "legacy",
      timeout: { execution: 600_000 },
      disabled: false,
    })
    expect(fake.mcpServers.get("mnogovid-system-scanner")).toEqual({
      type: "local",
      command: ["python3", `${repoPluginsRoot}/mnogovid-system-scanner/scripts/system_mcp.py`],
      protocol: "legacy",
      timeout: { execution: 1_800_000 },
      disabled: false,
    })

    const orchestrator = fake.agents.get("security-orchestrator")
    expect(orchestrator?.mode).toBe("subagent")
    expect(orchestrator?.permissions).toContainEqual({ action: "shell", resource: "*", effect: "ask" })
    expect(orchestrator?.permissions).toContainEqual({ action: "edit", resource: "*", effect: "deny" })
    expect(orchestrator?.permissions).toContainEqual({ action: "*", resource: "*", effect: "allow" })

    const sysScan = fake.commands.find((c) => c.name === "system-scan")
    expect(sysScan).toBeDefined()
    await sysScan!.execute({
      sessionID: "sess-1",
      prompt: { text: "--flag=demo" },
      delivery: "steer",
    })
    expect(fake.prompts.length).toBe(1)
    expect(fake.prompts[0].sessionID).toBe("sess-1")
    expect(fake.prompts[0].delivery).toBe("steer")
    expect(String(fake.prompts[0].text)).toContain("Run one unified system-scanner workflow.")
    expect(String(fake.prompts[0].text).endsWith("\n\n--flag=demo")).toBe(true)

    expect(fake.skills.size).toBe(12)

    await cleanup()
    expect(fake.disposed).toEqual(["mcp", "agent", "command", "skill"])
  })

  test("setup preserves user overrides and honors disable options", async () => {
    const fake = createFakeContext({
      systemScanner: false,
      skills: false,
    })
    fake.mcpServers.set("mnogovid-code-scanner", { type: "local", command: ["custom-python"], disabled: true })
    fake.agents.set("security-orchestrator", { id: "security-orchestrator", mode: "subagent", system: "custom" })

    await plugin.setup(fake.ctx)

    expect(fake.mcpServers.get("mnogovid-code-scanner")).toEqual({
      type: "local",
      command: ["custom-python"],
      disabled: true,
    })
    expect(fake.mcpServers.has("mnogovid-system-scanner")).toBe(false)
    expect(fake.agents.get("security-orchestrator")?.system).toBe("custom")
    expect(fake.agents.has("security-triage")).toBe(true)
    expect(fake.agents.has("system-orchestrator")).toBe(false)
    expect(fake.skills.size).toBe(0)
  })
})
