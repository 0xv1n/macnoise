# evasion

Defense evasion and anti-forensics: log clearing, timestamp manipulation, and history removal.

## Modules

### `evade_timestomp`
Creates an owned decoy file and sets its timestamps to 2000-01-01 via `os.Chtimes`. Cleanup removes the unchanged decoy. Maps to T1070.006.

### `evade_log_erase`
Runs `log erase --all`. Without root, macOS denies the attempt; with sufficient privileges it erases unified logs. A failed command launch is reported as an error. Maps to T1070.002.

### `evade_history_clear`
Removes real shell history files. By default, the targets are the current user's `.zsh_history` and `.bash_history`; `history_paths` replaces them. Cleanup cannot restore deleted history. Maps to T1070.003.

Run the [anti-forensics scenario](../../configs/scenarios/anti_forensics.yaml) to compose all three actions:

```bash
macnoise scenario configs/scenarios/anti_forensics.yaml --dry-run
```

### `evade_masquerade`
Copies a benign system utility (default `/usr/bin/true`) into a staging directory under a name that impersonates a legitimate macOS process (default `com.apple.WindowServer`), then executes it. The exec fires for a process whose name and location masquerade as a trusted system component while its real provenance differs. Maps to T1036.003, T1036.005.

The staged binary lives in the staging directory (default `/tmp/macnoise_masquerade`). MacNoise refuses to replace an existing destination. Cleanup removes only the unchanged binary and directories created by that invocation.

```bash
macnoise run evade_masquerade
macnoise run evade_masquerade --param masquerade_name=mdworker_shared --param source_binary=/bin/cp
```
