# file

Bounded file discovery, literal file operations, owned-decoy deletion and renaming, metadata changes, archiving, hiding, and decoy encryption.

## Modules

### `file_create`
Creates up to 100 files in a literal directory and publishes their concrete paths. `filename` and `content` create one exact, named file; `executable=true` uses mode 0755 for mounted-execution recipes. Existing files are never overwritten. Maps to T1074.001. Cleanup removes only unchanged files created by that invocation.

### `file_chmod`
Creates a unique private decoy in `work_dir`, sets its mode from 0600 to the requested four-digit octal mode, and publishes the path and observed mode. The mode must retain owner read permission so cleanup can verify the file before removing it. Existing files are never changed, and cleanup preserves later content or mode changes. Maps to T1222.002.

```bash
macnoise run file_chmod --param mode=0755
```

### `file_chown`
Creates a private decoy and changes its owner or group with `fchown`, recording the observed IDs. By default, it chooses another group the current user belongs to, so it can produce a real change without administrator privileges. Use `uid` or `gid` for a specific target; permission refusals are denied and unchanged IDs emit no ownership event. Cleanup removes only the unchanged decoy and preserves later ownership changes. Maps to T1222.002.

```bash
macnoise run file_chown
```

### `file_quarantine_set` and `file_quarantine_remove`
Set or remove `com.apple.quarantine` on one literal file. Neither module creates or deletes the target. Cleanup restores the prior attribute only while the file identity and attribute state still match; otherwise it reports a conflict and preserves the later state. Removing an already absent attribute reports an indeterminate check without a removal attempt. Set has no ATT&CK mapping; remove maps to T1553.001. Both publish the path after a successful change. The [quarantine scenario](../../configs/scenarios/gatekeeper_quarantine.yaml) creates one owned decoy and connects its actual path through both operations before checking global Gatekeeper status.

```bash
macnoise run file_quarantine_set --param target_path=/tmp/owned-decoy
macnoise run file_quarantine_remove --param target_path=/tmp/owned-decoy
```

### `file_modify`
Appends to one literal path and publishes it. Maps to T1565.001. Cleanup restores the original only if no later writer changed or replaced the file; otherwise it reports a conflict and preserves the later state.

### `file_delete`
Creates one decoy in a new private directory, then deletes it. The module never accepts an existing source path. Emits directory creation, file creation, and file deletion events. Maps to T1070.004. Cleanup removes the private directory.

```bash
macnoise run file_delete --param base_dir=/var/tmp
```

### `file_rename`
Creates one decoy in a new private directory, then renames it. Publishes the destination as `path` and `paths` for later scenario steps. The module never accepts an existing source path. Emits directory creation, file creation, and file rename events. Cleanup removes the renamed decoy and private directory if they are unchanged.

```bash
macnoise run file_rename --param base_dir=/var/tmp
macnoise scenario configs/scenarios/file_operations.yaml
```

### `file_find`
Finds up to 100 regular files beneath literal roots without following symbolic links. Exact names, extensions, depth, result count, and file size can be bounded. Publishes the concrete paths for later scenario steps. Maps to T1083.

```bash
macnoise run file_find --param roots=/Users/dev/Documents --param extensions=.txt,.docx
```

### `file_read`
Opens and reads up to 100 literal regular-file paths with contents discarded, then publishes the paths read successfully. Missing paths are indeterminate and permission refusals are denied. Maps to T1005.

```bash
macnoise run file_read --param paths=/tmp/one.txt,/tmp/two.txt
```

### `file_copy`
Copies up to 100 literal regular-file paths into one 0700 staging directory and publishes the copied paths and directory. Copies use 0600 mode, duplicate basenames are rejected, and existing destinations are never overwritten. Cleanup removes only unchanged copies and empty directories created by that invocation. Maps to T1005 and T1074.001.

```bash
macnoise run file_copy --param source_paths=/tmp/one.txt,/tmp/two.txt --param destination_dir=/tmp/macnoise_stage
```

Reusable recipes under `configs/scenarios/recipes/` provide bounded document, browser, credential-file, and keychain target sets beneath explicit roots. Scenarios connect those target lists to `file_read` or `file_copy`; `file_flow.yaml` connects discovery, read, copy, create, modify, and archive operations through typed paths.

### `file_archive`
Archives one existing literal file or directory using `zip` (default), `ditto`, or `tar`, and publishes the archive path. The source is never created, changed, or removed. The output path must be absent and outside the source, including through symlink aliases. Cleanup removes only the unchanged archive and empty parent directories created by that invocation. Maps to T1560.001. Requires the chosen tool in `PATH`.

```bash
macnoise run file_archive --param source_path=/tmp/stage
macnoise run file_archive --param source_path=/tmp/stage --param tool=ditto --param output_path=/tmp/staged.zip
```

### `file_encrypt`
Stages at most 100 plaintext decoys with randomized common file extensions, then encrypts each in place with AES-256-GCM (nonce prepended). Existing files are never overwritten. Maps to T1486. Cleanup removes only unchanged decoys and empty directories created by that invocation. The ransomware scenario composes this with a named `file_create` step to drop its ransom note.

```bash
macnoise run file_encrypt
macnoise run file_encrypt --param file_count=20 --param extension=.crypted
```

### `file_chflags`
Creates an owned decoy and sets its macOS hidden flag with `chflags`. Emits `file_hide_chflags` and maps to T1564.001. Cleanup removes only the unchanged decoy and empty directories created by that invocation. The [file hide scenario](../../configs/scenarios/file_hide.yaml) combines this operation with dotfile creation through `file_create`.

```bash
macnoise run file_chflags
macnoise run file_chflags --param work_dir=/var/tmp/macnoise_hide
macnoise scenario configs/scenarios/file_hide.yaml
```
