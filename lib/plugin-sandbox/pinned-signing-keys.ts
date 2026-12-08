// Plugin signing keys pinned into the client build.
//
// By default the browser takes the key it checks plugin bundles with from
// the server (/api/plugin-signing-pubkey), and the server signs bundles with
// a key it keeps itself (lib/admin/plugin-signing.ts). Whoever can replace
// that key, the bundles and the plugin registry (an admin account, write
// access to the admin data directory or the shared store) can then replace a
// privileged plugin, which holds the user's private keys, without the browser
// noticing.
//
// NEXT_PUBLIC_PLUGIN_SIGNING_KEYS pins the keys at build time instead. It is
// a list of base64 raw Ed25519 public keys (the `publicKey` that
// /api/plugin-signing-pubkey answers with), separated by commas or
// whitespace; list the old and the new key while rotating. With a pin:
//   - managed bundles must carry a signature, and only a pinned key may have
//     made it; the server's key is not used to verify anything;
//   - copies of managed bundles in IndexedDB are not run, since they carry no
//     signature: the loader downloads (and verifies) them every time;
//   - privileged plugins only start while the server's key is one of the
//     pinned keys, and a frame on the plugin origin checks the key the server
//     wrote into its document against the pin too.
// A pin with no valid key refuses every managed bundle; it never falls back
// to the server's key. Unset or blank, nothing changes.
//
// The pin is as safe as the JavaScript that carries it: it keeps out anyone
// who can change the server's data but not the code it serves.

const PUBLIC_KEY_LENGTH = 32;

let parsedFrom: string | undefined;
let parsed: Uint8Array[] | null = null;

function decodeKey(value: string): Uint8Array | null {
  try {
    const bin = atob(value);
    if (bin.length !== PUBLIC_KEY_LENGTH) return null;
    const bytes = new Uint8Array(PUBLIC_KEY_LENGTH);
    for (let i = 0; i < PUBLIC_KEY_LENGTH; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}

/**
 * The keys of a NEXT_PUBLIC_PLUGIN_SIGNING_KEYS value, or `null` when it is
 * unset or blank (no pin). Entries that are not a base64 raw 32-byte key are
 * left out with an error in the console, so a pin can end up with no keys.
 */
export function parsePinnedSigningKeys(value: string | undefined): Uint8Array[] | null {
  const entries = (value ?? '').split(/[\s,]+/).filter(Boolean);
  if (entries.length === 0) return null;
  const keys: Uint8Array[] = [];
  for (const entry of entries) {
    const key = decodeKey(entry);
    if (key) keys.push(key);
    else console.error(`[plugin-signing] NEXT_PUBLIC_PLUGIN_SIGNING_KEYS: "${entry}" is not a base64 Ed25519 public key; ignoring it`);
  }
  return keys;
}

/** The pinned keys of this build, or `null` when it pins none. */
export function pinnedSigningKeys(): Uint8Array[] | null {
  // Read on every call (Next inlines the value at build time; tests stub it).
  const value = process.env.NEXT_PUBLIC_PLUGIN_SIGNING_KEYS;
  if (value !== parsedFrom) {
    parsedFrom = value;
    parsed = parsePinnedSigningKeys(value);
  }
  return parsed;
}

/** Whether `key` (raw 32 bytes) is one of `keys`. */
export function isPinnedKey(key: Uint8Array, keys: readonly Uint8Array[]): boolean {
  return keys.some((pinned) => pinned.length === key.length && pinned.every((byte, i) => byte === key[i]));
}
