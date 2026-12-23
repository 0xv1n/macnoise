# clipboard

The clipboard modules use macOS `pbpaste` and `pbcopy` to exercise real pasteboard access. They default to the general pasteboard; `pasteboard=find`, `ruler`, or `font` selects another named pasteboard.

Pasteboard access needs a usable GUI session. Over SSH or on a headless runner, the commands can fail and the module reports an error.

`clipboard_read` runs `pbpaste -Prefer txt`, which prefers text but can return another supported representation. It reports the returned byte count without placing the content in an event or audit record. A zero-byte result is indeterminate and does not prove the pasteboard is empty. It maps to ATT&CK T1115.

`clipboard_write` writes `text` to the selected pasteboard and reports the byte count. The default is synthetic text. Writing to the general pasteboard replaces its current contents, and cleanup cannot reliably restore rich clipboard formats or later user changes. The module therefore leaves the new contents in place. It has no ATT&CK mapping because a clipboard write alone does not establish a collection technique.

Both modules record OCSF 1.10.0 Clipboard Activity audit records with the pasteboard name. Use `--dry-run` to preview the target before running.
