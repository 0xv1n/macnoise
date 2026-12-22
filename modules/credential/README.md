# credential

Native credential-store operations that report the observed command result without treating missing stores or tool failures as permission denials.

## Modules

### `cred_keychain_list`

Runs `security list-keychains -d user` and reports the configured search list. It publishes one selected target path for scenarios, using the configured default unless `keychain_path` is supplied. Listing alone makes no credential access claim.

### `cred_keychain_unlock`

Resolves the configured user default keychain, with a bounded search-list fallback, or uses `keychain_path` when supplied. If the target is absent, it emits `keychain_target_check` with an `indeterminate` outcome and does not emit an unlock attempt. Otherwise it runs `security unlock-keychain -p` and reports a grant, recognized authentication denial, missing target at command time, or unexpected error. The `password` parameter is sensitive and defaults to empty.

### `cred_keychain_dump`

Uses the same target selection, then runs `security dump-keychain` only when a target exists. Successful command output is discarded. Denials and failures are reported from the command result.

Unlock and dump attempts map to T1555.001. Target checks carry no ATT&CK technique. Keychain access control is separate from TCC, so these modules require no TCC privilege.

Run the composed stock scenario to list, unlock, and dump one concrete keychain in order:

```bash
macnoise scenario configs/scenarios/keychain_access.yaml --dry-run
macnoise scenario configs/scenarios/keychain_access.yaml
```
