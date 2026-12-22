# tcc

TCC permission probes covering Full Disk Access, Contacts, Accessibility, Screen Recording, Camera, and Microphone. Catalog metadata names the exact permission each probe exercises.

## Modules

### `tcc_fda`
Attempts to open the per-user `TCC.db` (`~/Library/Application Support/com.apple.TCC/TCC.db`). That file is owned by the user running the probe, so POSIX permits the read and only Full Disk Access decides the outcome; the system database under `/Library` is root-owned and would be refused by mode bits before TCC is ever consulted. Override with `--param tcc_path=<path>`. Maps to T1555.

### `tcc_contacts`
Enumerates the AddressBook directory. Maps to T1636.003.

Both probes report `result` as one of `granted`, `denied`, `absent`, or `error`. `absent` means the resource does not exist, so no TCC decision was made, and it is deliberately distinct from `denied` so that consumers counting denials do not treat an unused feature as a privacy refusal.

### `tcc_accessibility`
Reads UI elements through System Events via `osascript`, which requires the Accessibility permission. Returns data when granted, a specific authorization error (`-1719` / assistive access) when not. Emits `tcc_accessibility_probe` with `result` as `executed` (granted), `denied` (refused), or `indeterminate` (no GUI session to run System Events). Maps to T1056.001 — Accessibility is the permission that enables reading UI/secure-field contents as they are typed, a keylogging vector.

### `tcc_screen_recording`
Runs `screencapture` to a temp file, records the byte count, and deletes the file — the contents are never read or emitted. Emits `screen_capture_attempt`. Maps to T1113.

Unlike the other TCC probes this is **not** a granted/denied classifier: command-line `screencapture` exits 0 and writes a valid image whether or not Screen Recording is granted (the desktop is always capturable, other apps' windows are silently excluded), and no CLI signal reveals the grant. So the module reports only `executed` (the capture ran) or `indeterminate` (no display/GUI to attempt it), with `permission: indeterminate` in the details.

### `tcc_camera` and `tcc_microphone`
Use AVFoundation in the MacNoise process to check Camera or Microphone authorization. If permission is not determined, they request it by default, which can show a macOS dialog. Use `--param request_access=false` to check status without a dialog. An existing grant reports `executed`, an existing denial or restriction reports `denied`, and an undecided status without a request reports `indeterminate`. A first-time request reports the user's resulting decision. These modules request permission; they do not capture image or audio data.

Build with `make build` on macOS. Its embedded Info.plist has the required usage descriptions. A binary built without them cannot safely request these permissions. Run first-time requests in a GUI (Aqua) session; an ssh session cannot provide the dialog. The request respects the command timeout and has a 60-second cap, though macOS may leave its permission dialog open after MacNoise exits.
