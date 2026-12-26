import { loadMnogovidAssets, resolvePluginsRoot, type PermissionRule } from "./loader.ts"

type Registration = {
  dispose?: () => Promise<void> | void
}

type PluginOptions = {
  pluginsDir?: string
  python?: string
  codeScanner?: boolean
  systemScanner?: boolean
  agents?: boolean
  commands?: boolean
  skills?: boolean
  codemode?: boolean
}

type PluginContext = {
  options?: PluginOptions
  mcp: {
    transform(callback: (editor: {
      get(name: string): unknown
      set(name: string, config: Record<string, unknown>): void
    }) => void): Promise<Registration>
  }
  agent: {
    transform(callback: (editor: {
      get(id: string): unknown
      update(id: string, update: (agent: Record<string, unknown>) => void): void
    }) => void): Promise<Registration>
  }
  command: {
    transform(callback: (editor: {
      add(definition: {
        name: string
        description?: string
        execute(input: {
          sessionID: string
          prompt: Record<string, unknown> & { text?: string }
          delivery: "steer" | "queue"
        }): Promise<void>
      }): void
    }) => void): Promise<Registration>
  }
  skill: {
    transform(callback: (editor: {
      get(id: string): unknown
      add(skill: {
        id: string
        name: string
        description?: string
        path: string
        content: string
      }): void
    }) => void): Promise<Registration>
  }
  session: {
    prompt(input: Record<string, unknown>): Promise<unknown>
  }
}

export default {
  id: "mnogovid",
  async setup(ctx: PluginContext) {
    const options = ctx.options ?? {}
    const pluginsRoot = resolvePluginsRoot(
      import.meta.url,
      options.pluginsDir,
      process.env.MNOGOVID_PLUGINS_DIR,
    )
    const python =
      typeof options.python === "string" && options.python.trim()
        ? options.python.trim()
        : process.env.PYTHON?.trim() || "python3"

    const assets = loadMnogovidAssets(pluginsRoot, {
      codeScanner: options.codeScanner,
      systemScanner: options.systemScanner,
    })

    if (assets.servers.length === 0) {
      console.error(`mnogovid: no MCP server scripts found under ${pluginsRoot}`)
    }

    const registrations: Registration[] = []

    registrations.push(
      await ctx.mcp.transform((editor) => {
        for (const server of assets.servers) {
          if (editor.get(server.name)) continue
          const config: Record<string, unknown> = {
            type: "local",
            command: [python, server.script],
            protocol: "legacy",
            timeout: { execution: server.timeoutExecutionMs },
            disabled: false,
          }
          if (typeof options.codemode === "boolean") {
            config.codemode = options.codemode
          }
          editor.set(server.name, config)
        }
      }),
    )

    if (options.agents !== false && assets.agents.length > 0) {
      registrations.push(
        await ctx.agent.transform((editor) => {
          for (const agentAsset of assets.agents) {
            if (editor.get(agentAsset.id)) continue
            editor.update(agentAsset.id, (agent) => {
              agent.name = agentAsset.name
              if (agentAsset.description) agent.description = agentAsset.description
              agent.mode = agentAsset.mode
              agent.system = agentAsset.system
              const existing = Array.isArray(agent.permissions)
                ? (agent.permissions as PermissionRule[])
                : []
              agent.permissions = [...existing, ...agentAsset.permissions]
            })
          }
        }),
      )
    }

    if (options.commands !== false && assets.commands.length > 0) {
      registrations.push(
        await ctx.command.transform((editor) => {
          for (const command of assets.commands) {
            editor.add({
              name: command.name,
              description: command.description,
              async execute({ sessionID, prompt, delivery }) {
                const userText = typeof prompt?.text === "string" ? prompt.text.trim() : ""
                const text = userText ? `${command.template}\n\n${userText}` : command.template
                await ctx.session.prompt({
                  ...prompt,
                  sessionID,
                  text,
                  delivery,
                })
              },
            })
          }
        }),
      )
    }

    if (options.skills !== false && assets.skills.length > 0) {
      registrations.push(
        await ctx.skill.transform((editor) => {
          for (const skill of assets.skills) {
            if (editor.get(skill.id)) continue
            editor.add({
              id: skill.id,
              name: skill.name,
              description: skill.description,
              path: skill.path,
              content: skill.content,
            })
          }
        }),
      )
    }

    return async () => {
      await Promise.all(registrations.map((reg) => reg?.dispose?.()))
    }
  },
}
