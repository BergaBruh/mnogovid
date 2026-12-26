import { existsSync, readdirSync, readFileSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

export type PermissionEffect = "allow" | "ask" | "deny"

export type PermissionRule = {
  action: string
  resource: string
  effect: PermissionEffect
}

export type McpServerAsset = {
  name: string
  script: string
  timeoutExecutionMs: number
}

export type AgentAsset = {
  id: string
  name: string
  description?: string
  mode: "subagent" | "primary" | "all"
  system: string
  permissions: PermissionRule[]
}

export type CommandAsset = {
  name: string
  description?: string
  template: string
}

export type SkillAsset = {
  id: string
  name: string
  description?: string
  path: string
  content: string
}

export type MnogovidAssets = {
  servers: McpServerAsset[]
  agents: AgentAsset[]
  commands: CommandAsset[]
  skills: SkillAsset[]
}

type Frontmatter = {
  meta: Record<string, string | Record<string, string>>
  body: string
}

const VALID_MODES = new Set(["subagent", "primary", "all"])
const VALID_EFFECTS = new Set<PermissionEffect>(["allow", "ask", "deny"])
const ACTION_ALIASES: Record<string, string> = {
  bash: "shell",
}

const SERVER_SPECS = [
  {
    plugin: "mnogovid-code-scanner",
    script: "scripts/security_mcp.py",
    timeoutExecutionMs: 600_000,
  },
  {
    plugin: "mnogovid-system-scanner",
    script: "scripts/system_mcp.py",
    timeoutExecutionMs: 1_800_000,
  },
] as const

function unquote(value: string): string {
  const trimmed = value.trim()
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

export function parseFrontmatter(markdown: string): Frontmatter {
  const normalized = markdown.replace(/\r\n/g, "\n")
  if (!normalized.startsWith("---\n")) {
    return { meta: {}, body: normalized.trim() }
  }
  const endIndex = normalized.indexOf("\n---\n", 4)
  if (endIndex === -1) {
    return { meta: {}, body: normalized.trim() }
  }

  const rawHeader = normalized.slice(4, endIndex)
  const body = normalized.slice(endIndex + 5).trim()
  const meta: Record<string, string | Record<string, string>> = {}
  let currentMapKey: string | undefined

  for (const line of rawHeader.split("\n")) {
    if (!line.trim() || line.trim().startsWith("#")) continue

    const nestedMatch = line.match(/^[ \t]+([A-Za-z0-9_-]+):\s*(.*)$/)
    if (nestedMatch && currentMapKey) {
      const target = meta[currentMapKey]
      if (target && typeof target === "object") {
        target[nestedMatch[1]] = unquote(nestedMatch[2])
      }
      continue
    }

    const topMatch = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/)
    if (!topMatch) {
      currentMapKey = undefined
      continue
    }
    const [, key, rawValue] = topMatch
    if (!rawValue.trim()) {
      meta[key] = {}
      currentMapKey = key
    } else {
      meta[key] = unquote(rawValue)
      currentMapKey = undefined
    }
  }

  return { meta, body }
}

export function mapPermissions(raw: unknown): PermissionRule[] {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return []
  const rules: PermissionRule[] = []
  for (const [rawAction, rawEffect] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof rawEffect !== "string" || !VALID_EFFECTS.has(rawEffect as PermissionEffect)) continue
    const action = ACTION_ALIASES[rawAction] ?? rawAction
    rules.push({
      action,
      resource: "*",
      effect: rawEffect as PermissionEffect,
    })
  }
  return rules
}

export function resolvePluginsRoot(
  moduleUrl: string = import.meta.url,
  optionsPluginsDir?: unknown,
  envPluginsDir?: string,
): string {
  if (typeof optionsPluginsDir === "string" && optionsPluginsDir.trim()) {
    return resolve(optionsPluginsDir.trim())
  }
  if (typeof envPluginsDir === "string" && envPluginsDir.trim()) {
    return resolve(envPluginsDir.trim())
  }
  return resolve(dirname(fileURLToPath(moduleUrl)), "..")
}

function listFilesWithSuffix(dir: string, suffix: string): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(suffix))
    .map((entry) => entry.name)
    .sort()
}

function listSubdirs(dir: string): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()
}

export function loadMnogovidAssets(
  pluginsRoot: string,
  options: { codeScanner?: boolean; systemScanner?: boolean } = {},
): MnogovidAssets {
  const servers: McpServerAsset[] = []
  const agents: AgentAsset[] = []
  const commands: CommandAsset[] = []
  const skills: SkillAsset[] = []

  const enabledPlugins = SERVER_SPECS.filter((spec) => {
    if (spec.plugin === "mnogovid-code-scanner") return options.codeScanner !== false
    if (spec.plugin === "mnogovid-system-scanner") return options.systemScanner !== false
    return true
  })

  for (const spec of enabledPlugins) {
    const pluginDir = join(pluginsRoot, spec.plugin)
    const script = join(pluginDir, spec.script)
    if (existsSync(script)) {
      servers.push({
        name: spec.plugin,
        script,
        timeoutExecutionMs: spec.timeoutExecutionMs,
      })
    }

    const agentsDir = join(pluginDir, "adapters/opencode/.opencode/agents")
    for (const file of listFilesWithSuffix(agentsDir, ".md")) {
      const id = file.slice(0, -3)
      const { meta, body } = parseFrontmatter(readFileSync(join(agentsDir, file), "utf8"))
      const rawMode = typeof meta.mode === "string" ? meta.mode : "subagent"
      agents.push({
        id,
        name: id,
        description: typeof meta.description === "string" ? meta.description : undefined,
        mode: VALID_MODES.has(rawMode) ? (rawMode as AgentAsset["mode"]) : "subagent",
        system: body,
        permissions: mapPermissions(meta.permission),
      })
    }

    const commandsDir = join(pluginDir, "adapters/opencode/.opencode/commands")
    for (const file of listFilesWithSuffix(commandsDir, ".md")) {
      const name = file.slice(0, -3)
      const { meta, body } = parseFrontmatter(readFileSync(join(commandsDir, file), "utf8"))
      commands.push({
        name,
        description: typeof meta.description === "string" ? meta.description : undefined,
        template: body,
      })
    }

    const skillsDir = join(pluginDir, "skills")
    for (const dirName of listSubdirs(skillsDir)) {
      const skillPath = join(skillsDir, dirName, "SKILL.md")
      if (!existsSync(skillPath)) continue
      const { meta, body } = parseFrontmatter(readFileSync(skillPath, "utf8"))
      const id = typeof meta.name === "string" && meta.name.trim() ? meta.name.trim() : dirName
      skills.push({
        id,
        name: id,
        description: typeof meta.description === "string" ? meta.description : undefined,
        path: skillPath,
        content: body,
      })
    }
  }

  return { servers, agents, commands, skills }
}
