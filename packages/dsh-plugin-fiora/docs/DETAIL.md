# fiora audit panel

A sidebar panel that drives the `fiora` CLI through the current Session's Agent.

- **Start**: enter a local path or a Git URL, pick a model, and press **Start scan**. The panel sends one message to the Session; the Agent runs `fiora run` and reports in the conversation as usual.
- **Progress**: the panel reads the audit ledger under `<repo>/.fiora/` and shows the last stage that ran and the token use.
- **Findings**: HIGH and CRITICAL findings that are not false positives, with file, line, category, and verification state. The path of the full HTML report is shown; open it from the file system.

## Requirements

- `fiora` on the Host's `PATH` (`cargo install --path crates/fiora-cli`, or a release tarball).
- A model configured for fiora (pi `models.json`).

The panel itself starts no process. It only sends a prompt and reads files.
