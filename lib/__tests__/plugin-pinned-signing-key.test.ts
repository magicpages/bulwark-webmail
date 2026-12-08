import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createHash, generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import type { InstalledPlugin } from '../plugin-types';

// A build with NEXT_PUBLIC_PLUGIN_SIGNING_KEYS checks managed bundles against
// those keys only, and starts privileged plugins only while the server's key
// is one of them (lib/plugin-sandbox/pinned-signing-keys.ts).

const mocks = vi.hoisted(() => ({
  apiFetch: vi.fn(),
  getCode: vi.fn(),
  saveCode: vi.fn(),
  createBackgroundInstance: vi.fn(),
}));

vi.mock('@/lib/browser-navigation', () => ({
  apiFetch: (...args: unknown[]) => mocks.apiFetch(...args),
}));
vi.mock('../plugin-storage', () => ({
  pluginStorage: {
    getCode: (...args: unknown[]) => mocks.getCode(...args),
    saveCode: (...args: unknown[]) => mocks.saveCode(...args),
    deleteCode: vi.fn(),
  },
}));
vi.mock('../plugin-sandbox/host-bridge', () => ({
  createBackgroundInstance: (...args: unknown[]) => mocks.createBackgroundInstance(...args),
  forEachInstance: vi.fn(),
  snapshotRegionalSettings: vi.fn(),
  SandboxInstance: class {},
}));
vi.mock('../plugin-sandbox/host-api', () => ({ cancelPluginDialogs: vi.fn() }));
vi.mock('../plugin-sandbox/shortcuts', () => ({ registerShortcuts: vi.fn(() => () => {}) }));
vi.mock('@/hooks/use-config', () => ({ fetchConfig: vi.fn(async () => ({})) }));

import { parsePinnedSigningKeys, pinnedSigningKeys } from '../plugin-sandbox/pinned-signing-keys';
import { verifySignature, serverKeyIsPinned, invalidatePluginSigningKeyCache } from '../plugin-sandbox/bundle-signing';
import { downloadManagedBundle } from '../plugin-sandbox/bundle-fetch';
import { loadSandboxedPlugin, unloadSandboxedPlugin, setSandboxStoreAccessor, PINNED_KEY_MISMATCH_ERROR } from '../plugin-sandbox/loader';

function keyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  return { privateKey, publicKey: spki.subarray(spki.length - 32).toString('base64') };
}

const operator = keyPair();
const next = keyPair();
const intruder = keyPair();

const CODE = 'export default { activate() {} }';
const HASH = createHash('sha256').update(CODE, 'utf-8').digest('hex');
const sign = (key: KeyObject, code = CODE) => nodeSign(null, Buffer.from(code, 'utf-8'), key).toString('base64');

/** What the server answers: its public key, and bundles signed with its private key. */
let server: { publicKey: string | null; privateKey: KeyObject; signed: boolean };

function serve(url: string) {
  if (url === '/api/plugin-signing-pubkey') {
    return server.publicKey
      ? { ok: true, status: 200, json: async () => ({ algorithm: 'ed25519', publicKey: server.publicKey }) }
      : { ok: false, status: 500, json: async () => ({ error: 'Signing key unavailable' }) };
  }
  const signature = server.signed ? sign(server.privateKey) : null;
  return {
    ok: true,
    status: 200,
    headers: { get: (name: string) => (name.toLowerCase() === 'x-bundle-signature' ? signature : null) },
    text: async () => CODE,
  };
}

function privileged(overrides: Partial<InstalledPlugin> = {}): InstalledPlugin {
  return {
    id: 'smime',
    name: 'S/MIME',
    version: '1.0.0',
    author: 'admin',
    description: '',
    type: 'hook',
    permissions: ['crypto:full'],
    entrypoint: 'index.js',
    enabled: true,
    status: 'enabled',
    settings: {},
    managed: true,
    adminApproved: true,
    tier: 'privileged',
    bundleHash: HASH,
    ...overrides,
  };
}

let statuses: Array<{ id: string; status: string; error?: string }>;
const lastStatus = () => statuses[statuses.length - 1];
const bundleDownloads = () => mocks.apiFetch.mock.calls.filter(([url]) => String(url).includes('/bundle')).length;

beforeEach(() => {
  server = { publicKey: operator.publicKey, privateKey: operator.privateKey, signed: true };
  invalidatePluginSigningKeyCache();
  mocks.apiFetch.mockReset().mockImplementation(async (url: string) => serve(url));
  mocks.getCode.mockReset().mockResolvedValue(null);
  mocks.saveCode.mockReset().mockResolvedValue(undefined);
  mocks.createBackgroundInstance.mockReset().mockImplementation(() => ({
    initPromise: Promise.resolve({ hooks: [], slots: [], shortcuts: [] }),
    invokeHook: vi.fn(),
    closed: false,
    destroy: vi.fn(),
  }));
  statuses = [];
  setSandboxStoreAccessor({ setPluginStatus: (id, status, error) => { statuses.push({ id, status, error }); } });
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'info').mockImplementation(() => {});
});

afterEach(() => {
  unloadSandboxedPlugin('smime');
  unloadSandboxedPlugin('helper');
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('parsePinnedSigningKeys', () => {
  it('pins nothing when unset or blank', () => {
    expect(parsePinnedSigningKeys(undefined)).toBeNull();
    expect(parsePinnedSigningKeys('  ')).toBeNull();
  });

  it('reads a list separated by commas or whitespace', () => {
    const keys = parsePinnedSigningKeys(` ${operator.publicKey},${next.publicKey}\n`);
    expect(keys?.map((k) => Buffer.from(k).toString('base64'))).toEqual([operator.publicKey, next.publicKey]);
  });

  it('drops what is not a key, and a pin of nothing but that pins no key at all', () => {
    expect(parsePinnedSigningKeys(`AAAA ${operator.publicKey}`)).toHaveLength(1);
    expect(parsePinnedSigningKeys('not-a-key AAAA')).toEqual([]);
  });

  it('follows the build value', () => {
    expect(pinnedSigningKeys()).toBeNull();
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    expect(pinnedSigningKeys()).toHaveLength(1);
  });
});

describe('verifySignature', () => {
  it('without a pin, trusts the key the server hands out (unchanged)', async () => {
    server = { ...server, publicKey: intruder.publicKey, privateKey: intruder.privateKey };
    await expect(verifySignature(CODE, sign(intruder.privateKey))).resolves.toBe(true);
  });

  it('with a pin, accepts the pinned key without asking the server', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    await expect(verifySignature(CODE, sign(operator.privateKey))).resolves.toBe(true);
    expect(mocks.apiFetch).not.toHaveBeenCalled();
  });

  it('with a pin, refuses a signature by a key the server swapped in', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    server = { ...server, publicKey: intruder.publicKey, privateKey: intruder.privateKey };
    await expect(verifySignature(CODE, sign(intruder.privateKey))).resolves.toBe(false);
  });

  it('accepts every key of the list while rotating', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', `${operator.publicKey},${next.publicKey}`);
    await expect(verifySignature(CODE, sign(operator.privateKey))).resolves.toBe(true);
    await expect(verifySignature(CODE, sign(next.privateKey))).resolves.toBe(true);
    await expect(verifySignature(CODE, sign(intruder.privateKey))).resolves.toBe(false);
  });

  it('refuses everything when the pin holds no valid key', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', 'garbage');
    await expect(verifySignature(CODE, sign(operator.privateKey))).resolves.toBe(false);
  });
});

describe('serverKeyIsPinned', () => {
  it('is true without a pin and does not ask the server', async () => {
    await expect(serverKeyIsPinned()).resolves.toBe(true);
    expect(mocks.apiFetch).not.toHaveBeenCalled();
  });

  it('follows whether the server key is in the pin', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', `${next.publicKey} ${operator.publicKey}`);
    await expect(serverKeyIsPinned()).resolves.toBe(true);
    invalidatePluginSigningKeyCache();
    server.publicKey = intruder.publicKey;
    await expect(serverKeyIsPinned()).resolves.toBe(false);
    invalidatePluginSigningKeyCache();
    server.publicKey = null;
    await expect(serverKeyIsPinned()).resolves.toBe(false);
  });
});

describe('downloadManagedBundle with a pin', () => {
  it('refuses an unsigned bundle of any tier', async () => {
    server.signed = false;
    await expect(downloadManagedBundle('helper')).resolves.toBe(CODE);
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    await expect(downloadManagedBundle('helper')).rejects.toThrow(/not signed/);
  });
});

describe('loading a privileged plugin', () => {
  it('without a pin, runs a bundle the server signed with whatever key it has (unchanged)', async () => {
    server = { ...server, publicKey: intruder.publicKey, privateKey: intruder.privateKey };
    await loadSandboxedPlugin(privileged());
    expect(lastStatus()).toMatchObject({ id: 'smime', status: 'running' });
  });

  it('with the server key pinned, runs it', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    await loadSandboxedPlugin(privileged());
    expect(lastStatus()).toMatchObject({ id: 'smime', status: 'running' });
    expect(mocks.createBackgroundInstance).toHaveBeenCalledTimes(1);
  });

  it('with another key pinned than the server has, refuses it before any download or frame', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    server = { ...server, publicKey: intruder.publicKey, privateKey: intruder.privateKey };
    await loadSandboxedPlugin(privileged());
    expect(lastStatus()).toMatchObject({ id: 'smime', status: 'error', error: PINNED_KEY_MISMATCH_ERROR });
    expect(bundleDownloads()).toBe(0);
    expect(mocks.createBackgroundInstance).not.toHaveBeenCalled();
  });

  it('with a pin, does not run the copy in IndexedDB but a verified download', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    mocks.getCode.mockResolvedValue(CODE);
    await loadSandboxedPlugin(privileged());
    expect(lastStatus()).toMatchObject({ id: 'smime', status: 'running' });
    expect(mocks.getCode).not.toHaveBeenCalled();
    expect(bundleDownloads()).toBe(1);
  });

  it('with a pin, refuses a bundle signed by another key even when the server key is pinned', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    server.privateKey = intruder.privateKey;
    await loadSandboxedPlugin(privileged());
    expect(lastStatus()).toMatchObject({ id: 'smime', status: 'error' });
    expect(lastStatus().error).toMatch(/signature verification failed/);
    expect(mocks.createBackgroundInstance).not.toHaveBeenCalled();
  });
});

describe('loading a managed plugin that is not privileged', () => {
  it('without a pin, runs the copy in IndexedDB (unchanged)', async () => {
    mocks.getCode.mockResolvedValue(CODE);
    await loadSandboxedPlugin(privileged({ id: 'helper', tier: undefined, permissions: [] }));
    expect(lastStatus()).toMatchObject({ id: 'helper', status: 'running' });
    expect(bundleDownloads()).toBe(0);
  });

  it('with a pin, refuses a bundle the server signed with a key not pinned', async () => {
    vi.stubEnv('NEXT_PUBLIC_PLUGIN_SIGNING_KEYS', operator.publicKey);
    server = { ...server, publicKey: intruder.publicKey, privateKey: intruder.privateKey };
    await loadSandboxedPlugin(privileged({ id: 'helper', tier: undefined, permissions: [] }));
    expect(lastStatus()).toMatchObject({ id: 'helper', status: 'error' });
    expect(mocks.createBackgroundInstance).not.toHaveBeenCalled();
  });
});
