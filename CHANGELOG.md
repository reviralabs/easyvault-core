# Changelog

Versions match the Easy Vault app release that first shipped them. Released formats never
change: every version opens vaults written by every earlier one (see [FORMAT.md](FORMAT.md),
"Versions"). Security fixes are written up in [SECURITY.md](SECURITY.md).

## 1.5.0 (December 2026)

No change to the code or the file format. Easy Vault 1.5 adds Private Photo Finder and
Flashlight View, which live in the app, not here.

- Changelog and release tags; tests also run every week, so the badge reflects current
  toolchains.

## 1.4.0 (November 2026)

- Index: optional `favorite` and `duration` fields per item. Older readers ignore them.

## 1.3.0 (November 2026)

- **Security fix:** thumbnails get their own key, derived from the item key with HKDF. They
  used to share their item's key and nonces. Existing thumbnails are re-encrypted on the first
  unlock. See SECURITY.md.
- **Security fix:** the inbox's private key moves into the main vault's encrypted index, so
  files saved while the vault is locked open only after unlocking it. It used to be in the
  app's Keychain. See SECURITY.md.
- Encrypted export (`Vault.exportEncrypted`): one vault folder with only the recovery keyslot,
  and the browser opener in `web/` (works offline; English, German, Spanish, Portuguese, Dutch
  and Italian), tested in CI.
- Backups per device: each device keeps its own backup under `devices/<device ID>/`, with
  `backup.json` recording when it last changed. Restore tries the recovery key on every
  device's backup. Backups in the old shared layout still restore.
- An export no longer fails as a whole if one item's file is missing; once a vault's
  thumbnails are re-encrypted, a thumbnail under the old key is refused.

## 1.2.0 (November 2026)

First public release. Encryption and file format version 1 as shipped in Easy Vault 1.2:
AES-256-GCM with a key per item in 1 MiB chunks, Argon2id bound to the Secure Enclave,
keyslots for passcode, Face ID and recovery key, and encrypted iCloud backup. Adds
`evdecrypt`, which opens a vault folder with its recovery key, without the app.
