# Backups, Snapshots & Encryption

AegisRoute stores its working archive locally in SQLite (`~/.aegisroute/context/context.sqlite3` on Windows, `~/.local/share/AegisRoute/context/context.sqlite3` on Linux/macOS, or `$AEGIS_DATA_DIR/context/context.sqlite3`).

## 1. Portable Verified Snapshots

Portable snapshots export normalized JSON conversations with a SHA-256 manifest (`aegis-context-json-v1`). They do **not** include binary attachments or internal watcher cursors.

```bash
# Create a snapshot
aegis snapshot --output snapshots/memory.zip

# Verify manifest and SHA-256 without extracting
aegis snapshot --verify snapshots/memory.zip

# Merge snapshot conversations into a target store
aegis snapshot --restore snapshots/memory.zip --store local/restored.sqlite3
```

## 2. Full Consistent SQLite Backups

Full backups capture the complete SQLite archive (revisions, attachments, FTS index, and capture checkpoints) using SQLite's online backup API. Restore always writes to a brand-new file and never overwrites a live store.

```bash
aegis context backup --directory backups/full-store --keep 7
aegis context backup --restore backups/full-store/store-*.zip --output local/restored.sqlite3
```

## 3. Streaming AES-256-GCM Encrypted Backups

Install the optional crypto extra:

```bash
pip install -e ".[crypto]"
```

Encrypt and verify a backup archive locally (`.aegisenc`, authenticated per 1 MiB chunk with header digest AAD):

```bash
# Create an encrypted backup (key protected by Windows DPAPI on Windows, or 0600 file on POSIX)
aegis context backup-encrypted --output backups/archive.zip.aegisenc

# Export a base64url offline recovery key for disaster recovery (store safely offline!)
aegis context backup-key-export --output /secure/usb/aegis-recovery.key

# Decrypt and restore into a brand-new SQLite database
aegis context backup-restore-encrypted \
  --input backups/archive.zip.aegisenc \
  --output local/restored.sqlite3 \
  --recovery-key-file /secure/usb/aegis-recovery.key
```
