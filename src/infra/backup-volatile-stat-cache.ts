type BackupLinkCacheKey = `${number}:${number}`;

// node-tar emits hardlink entries when this cache returns an earlier inode path.
// Suppressing both reads and writes keeps every backup entry independently restorable.
class BackupLinkCache extends Map<BackupLinkCacheKey, string> {
  override get(_key: BackupLinkCacheKey): undefined {
    return undefined;
  }

  override set(_key: BackupLinkCacheKey, _value: string): this {
    return this;
  }
}

export function createBackupLinkCache(): Map<BackupLinkCacheKey, string> {
  return new BackupLinkCache();
}
