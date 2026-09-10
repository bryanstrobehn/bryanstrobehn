// Parser/serializer for Valheim character saves (.fch), player version 46 (Valheim 1.0).
// Field order mirrors PlayerProfile.SavePlayerToDisk in assembly_valheim.dll 1.0.7 — see PLAN.md §2.
// No Node imports: this module runs unchanged in the browser (Web Crypto for SHA-512).

import { Reader, Writer, FormatError, decodeText } from './zpackage.js';

export { FormatError };

export const PLAYER_VERSION = 46;
export const PLAYER_DATA_VERSION = 33;
export const INVENTORY_VERSION = 109;

const HASH_LENGTH = 64;
const STAT_CHEATS = 5; // PlayerStatType.Cheats

// Per-stat-set string->float dictionaries that follow the enemy stats, in file order.
const TRAILING_DICTS = ['itemPickup', 'itemCraft', 'pickable', 'foodEaten', 'piecesPlaced'];

export class UnsupportedVersionError extends FormatError {
  constructor(what, found, expected) {
    super(`unsupported ${what} version ${found} (this tool understands ${expected})`);
    this.name = 'UnsupportedVersionError';
    this.found = found;
  }
}

export async function sha512(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-512', bytes));
}

/** Index of the first byte where a and b differ, or -1 if they're identical. */
export function firstDifference(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return i;
  }
  return a.length === b.length ? -1 : n;
}

/** Parses a whole .fch file. Throws FormatError on anything it doesn't fully understand. */
export async function parseFch(fileBytes) {
  const outer = new Reader(fileBytes);
  const payload = outer.byteArray();
  const hashLength = outer.i32();
  if (hashLength !== HASH_LENGTH) {
    throw new FormatError(`expected a ${HASH_LENGTH}-byte checksum, found length ${hashLength}`, outer.pos - 4);
  }
  const storedHash = outer.take(HASH_LENGTH);
  if (outer.remaining !== 0) throw new FormatError(`${outer.remaining} unexpected bytes after the checksum`, outer.pos);
  if (firstDifference(await sha512(payload), storedHash) !== -1) {
    throw new FormatError('checksum mismatch — the file is corrupt or was edited by another tool');
  }
  return parsePayload(payload);
}

function parsePayload(payload) {
  const r = new Reader(payload);
  const version = r.i32();
  if (version !== PLAYER_VERSION) throw new UnsupportedVersionError('character file', version, PLAYER_VERSION);

  const statCount = r.count();
  const statSets = [];
  for (let n = r.count(), i = 0; i < n; i++) statSets.push(readStatSet(r, statCount));

  const firstSpawn = r.bool();
  const worlds = [];
  for (let n = r.count(), i = 0; i < n; i++) worlds.push(readWorld(r));

  const name = r.str();
  const playerId = r.i64();
  const startSeed = r.str();
  const usedCheatsOffset = r.pos; // offset within the payload; the file offset is 4 more
  const usedCheats = r.bool();
  const dateCreated = r.i64();
  const playerData = r.bool() ? r.byteArray() : null;
  if (r.remaining !== 0) throw new FormatError(`${r.remaining} unparsed bytes at the end of the character data`, r.pos);

  return {
    version, statCount, statSets, firstSpawn, worlds,
    name, playerId, startSeed, usedCheats, usedCheatsOffset, dateCreated, playerData,
  };
}

function readStatSet(r, statCount) {
  const stats = new Uint32Array(statCount);
  for (let i = 0; i < statCount; i++) stats[i] = r.u32();
  const set = { stats };
  set.knownWorlds = readDict(r);
  set.knownWorldKeys = readDict(r);
  set.knownCommands = readDict(r);
  set.enemyStats = [];
  for (let n = r.count(), i = 0; i < n; i++) set.enemyStats.push(readDict(r));
  for (const key of TRAILING_DICTS) set[key] = readDict(r);
  return set;
}

// Kept as [rawKey, floatBits] pairs to preserve file order exactly.
function readDict(r) {
  const entries = [];
  for (let n = r.count(), i = 0; i < n; i++) entries.push([r.str(), r.u32()]);
  return entries;
}

function readWorld(r) {
  return {
    uid: r.i64(),
    hasCustomSpawn: r.bool(),
    spawnPoint: r.take(12),
    hasLogoutPoint: r.bool(),
    logoutPoint: r.take(12),
    hasDeathPoint: r.bool(),
    deathPoint: r.take(12),
    homePoint: r.take(12),
    mapData: r.bool() ? r.byteArray() : null,
  };
}

export function serializePayload(p) {
  const w = new Writer();
  w.i32(p.version);
  w.i32(p.statCount);
  w.i32(p.statSets.length);
  for (const set of p.statSets) {
    for (const bits of set.stats) w.u32(bits);
    writeDict(w, set.knownWorlds);
    writeDict(w, set.knownWorldKeys);
    writeDict(w, set.knownCommands);
    w.i32(set.enemyStats.length);
    for (const dict of set.enemyStats) writeDict(w, dict);
    for (const key of TRAILING_DICTS) writeDict(w, set[key]);
  }

  w.bool(p.firstSpawn);
  w.i32(p.worlds.length);
  for (const world of p.worlds) {
    w.i64(world.uid);
    w.bool(world.hasCustomSpawn);
    w.raw(world.spawnPoint);
    w.bool(world.hasLogoutPoint);
    w.raw(world.logoutPoint);
    w.bool(world.hasDeathPoint);
    w.raw(world.deathPoint);
    w.raw(world.homePoint);
    w.bool(world.mapData !== null);
    if (world.mapData !== null) w.byteArray(world.mapData);
  }

  w.str(p.name);
  w.i64(p.playerId);
  w.str(p.startSeed);
  w.bool(p.usedCheats);
  w.i64(p.dateCreated);
  w.bool(p.playerData !== null);
  if (p.playerData !== null) w.byteArray(p.playerData);
  return w.finish();
}

function writeDict(w, entries) {
  w.i32(entries.length);
  for (const [key, bits] of entries) {
    w.str(key);
    w.u32(bits);
  }
}

/** Builds a complete .fch file (payload + fresh SHA-512) from a parsed profile. */
export async function serializeFch(profile) {
  const payload = serializePayload(profile);
  const hash = await sha512(payload);
  const w = new Writer(payload.length + 8 + hash.length);
  w.byteArray(payload);
  w.byteArray(hash);
  return w.finish();
}

/**
 * Returns the file with the character cheat flag cleared, or null if the flag isn't set.
 * Only the flag byte and the checksum may change; any other difference is a bug and aborts.
 */
export async function clearCheatFlag(fileBytes) {
  const profile = await parseFch(fileBytes);
  if (!profile.usedCheats) return null;

  const cleaned = await serializeFch({ ...profile, usedCheats: false });
  if (cleaned.length !== fileBytes.length) throw new Error('internal error: cleaned file changed size');
  const flagAt = 4 + profile.usedCheatsOffset;
  const hashStart = cleaned.length - HASH_LENGTH;
  for (let i = 0; i < hashStart; i++) {
    if (cleaned[i] !== fileBytes[i] && i !== flagAt) throw new Error(`internal error: unexpected change at byte ${i}`);
  }
  if ((await parseFch(cleaned)).usedCheats) throw new Error('internal error: flag still set after clearing');
  return cleaned;
}

/**
 * Reads the inventory out of the player-data blob (Player.Save). Read-only — the blob itself is
 * re-serialized verbatim. Returns null for a character that has never spawned.
 */
export function parseInventory(playerData) {
  if (playerData === null) return null;
  const r = new Reader(playerData);
  const version = r.i32();
  if (version !== PLAYER_DATA_VERSION) throw new UnsupportedVersionError('player data', version, PLAYER_DATA_VERSION);
  r.take(16); // maxHealth, health, maxStamina, timeSinceDeath
  r.str(); // guardianPower
  r.take(4); // guardianPowerCooldown

  const inventoryVersion = r.i32();
  if (inventoryVersion !== INVENTORY_VERSION) {
    throw new UnsupportedVersionError('inventory', inventoryVersion, INVENTORY_VERSION);
  }
  const items = [];
  for (let n = r.u16(), i = 0; i < n; i++) items.push(readItem(r));

  // Sanity check that the item parse ended on a field boundary: m_knownRecipes (count + strings) comes next.
  for (let n = r.count(), i = 0; i < n; i++) r.str();
  return items;
}

// ItemDrop.ItemData.Save — optional fields are gated by a flags byte.
function readItem(r) {
  const durability = r.i32() / 100;
  const gridX = r.u8();
  const gridY = r.u8();
  r.u8(); // worldLevel
  const flags = r.u8();
  const quality = flags & 0x04 ? r.u16() : 1;
  const stack = flags & 0x08 ? r.u16() : 1;
  if (flags & 0x10) r.i32(); // variant
  let crafterName = '';
  if (flags & 0x20) {
    r.i64(); // crafterID
    crafterName = decodeText(r.str());
  }
  const prefabHash = flags & 0x40 ? r.i32() : 0;
  const customDataCount = flags & 0x80 ? r.numItems() : 0;
  for (let i = 0; i < customDataCount; i++) {
    r.str();
    r.str();
  }
  const cheated = (r.u8() & 1) !== 0;
  return { prefabHash, stack, quality, durability, gridX, gridY, equipped: (flags & 0x02) !== 0, crafterName, cheated };
}

const floatView = new Float32Array(1);
const bitsView = new Uint32Array(floatView.buffer);

function bitsToFloat(bits) {
  bitsView[0] = bits;
  return floatView[0];
}

/** The facts a person needs about a character's achievement eligibility. */
export function summarize(profile) {
  const lifetime = profile.statSets[0];
  return {
    name: decodeText(profile.name),
    playerId: profile.playerId.toString(),
    version: profile.version,
    created: new Date(Number(profile.dateCreated) * 1000),
    worldCount: profile.worlds.length,
    usedCheats: profile.usedCheats,
    cheatCommandCount: lifetime ? bitsToFloat(lifetime.stats[STAT_CHEATS]) : 0,
    commandHistory: (lifetime?.knownCommands ?? []).map(([key, bits]) => ({
      command: decodeText(key),
      count: bitsToFloat(bits),
    })),
    inventory: parseInventory(profile.playerData),
  };
}
