## Architectural Constraints (Ports & Adapters)

To preserve long-term stability and minimize the impact of external dependency updates (Lean IT & least-privilege isolation), all code changes must adhere to the following isolation principles:

1. **Isolate External APIs (Adapter Pattern):** Do not leak types or traits from external crates (e.g., `rtnetlink`, `ksni`, `eframe`) into core business logic. Wrap all external system calls and third-party libraries in dedicated, narrow adapter modules.

2. **Internal Data Structures:** Adapters must translate third-party data into pure, project-specific internal structs (e.g., `BunkerStatus`) before passing them to other modules.

3. **Immutable IPC Contract:** The `bunker-ipc` crate is the strict boundary between the privileged daemon and unprivileged clients. It must remain ultra-lean, depending ONLY on standard library types, `serde`, and `bincode`. Never introduce platform-specific or UI-specific dependencies into the IPC layer.

4. **Minimal Dependency Tree:** Before introducing a new external crate, verify if the functionality can be securely implemented using the standard library or direct kernel interfaces (e.g., Netlink / raw sockets).

5. **Privilege Separation & Least-Privilege Execution:** Unprivileged crates (`bunker`, `bunker-ui`) must never require `root` or `sudo` privileges directly. All privileged kernel operations (`netns`, `setns`, raw sockets, WireGuard management) must be strictly encapsulated within the daemon (`bunkerd`) or a minimal capability-scoped execution boundary.

6. **Encrypted State Persistence & Storage Hygiene:** User state must strictly adhere to the XDG Base Directory specification (storing state in `$XDG_STATE_HOME/bunkerdesk/sessions.json`, lowercase naming). Any persistent files storing sensitive parameters or credentials must enforce strict mode `0600` permissions (`0700` for parent directories), and cryptographic secrets must never be written to persistent storage in plaintext.
