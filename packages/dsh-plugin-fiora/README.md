# fiora-dsh-plugin

A DeepSeek Harness (DSH) sidebar panel that drives the `fiora` code-audit CLI.

- **Start a scan** on a local path or a Git URL, pick a model and worker count.
- **Follow progress**: stage, token use, and HIGH+ findings read from the audit ledger (`<repo>/.fiora/`).
- **Browse findings** with file, line, category, and verification state.

The panel starts no process of its own. **Start scan** sends one message to a Session; the Session's Agent runs `fiora run` and reports in the conversation. The panel reads the ledger through the Host's file Remote and refreshes every 2.5 s.

## Install

```bash
# 1. fiora CLI on PATH (one of)
cargo install --path crates/fiora-cli          # from a fiora checkout
curl -fsSL https://github.com/Ryze-T/fiora/releases/latest/download/fiora-macos-arm64.tar.gz | tar xz

# 2. the plugin
dsh plugin add fiora-dsh-plugin               # or: Plugins → Add plugin → fiora-dsh-plugin
```

Then open **fiora audit** in the sidebar.

## Requirements

- DSH with the Web client (Desktop or `dsh web`).
- `fiora` on the Host's `PATH`.
- A model configured for fiora (pi `models.json`); the panel's model field is optional.

## How it works

```
Panel (Client plugin) ──session.prompt──▶ Session Agent ──bash──▶ fiora run
       │                                                              │
       └──── workspaceFiles.read/list ◀──── <repo>/.fiora/ ◀──────────┘
```

No Host Remote is added and no process is spawned by the plugin, so it installs as an ordinary bundle.
