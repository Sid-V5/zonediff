import type { CidrRange, PortInterval, Protocol } from './types';

const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function parseIpv4(ip: string): number | null {
  const match = IPV4_REGEX.exec(ip.trim());
  if (!match) return null;
  let value = 0;
  for (let i = 1; i <= 4; i++) {
    const octet = Number(match[i]);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

export function formatIpv4(num: number): string {
  const u = num >>> 0;
  return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`;
}

export function parseCidr(rawInput: string): CidrRange | null {
  const raw = rawInput.trim();
  if (!raw) return null;
  const normalized = raw.toLowerCase();
  if (normalized === 'any' || normalized === '*') {
    return {
      raw,
      canonical: '0.0.0.0/0',
      start: 0,
      end: 0xffffffff,
      prefix: 0,
      hostCount: 4294967296,
    };
  }

  const slashIdx = raw.indexOf('/');
  const ipPart = slashIdx === -1 ? raw : raw.slice(0, slashIdx).trim();
  const prefixPart = slashIdx === -1 ? '32' : raw.slice(slashIdx + 1).trim();

  const ipNum = parseIpv4(ipPart);
  if (ipNum === null) return null;

  if (!/^\d{1,2}$/.test(prefixPart)) return null;
  const prefix = Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const start = (ipNum & mask) >>> 0;
  const hostMask = (~mask) >>> 0;
  const end = (start | hostMask) >>> 0;
  const hostCount = end - start + 1;

  return {
    raw,
    canonical: `${formatIpv4(start)}/${prefix}`,
    start,
    end,
    prefix,
    hostCount,
  };
}

export function cidrIntersects(a: CidrRange, b: CidrRange): boolean {
  return a.start <= b.end && b.start <= a.end;
}

export function cidrContains(outer: CidrRange, inner: CidrRange): boolean {
  return outer.start <= inner.start && outer.end >= inner.end;
}

export function cidrIntersection(a: CidrRange, b: CidrRange): { start: number; end: number } | null {
  const start = Math.max(a.start, b.start);
  const end = Math.min(a.end, b.end);
  if (start > end) return null;
  return { start, end };
}

export function parsePortRange(rawInput: string | number | undefined | null): PortInterval | null {
  if (rawInput === undefined || rawInput === null) return null;
  const raw = String(rawInput).trim();
  if (!raw) return null;
  const lower = raw.toLowerCase();
  if (lower === 'any' || lower === '*' || lower === '-1' || lower === 'all') {
    return { raw, from: 0, to: 65535 };
  }

  if (lower.includes('-')) {
    const parts = lower.split('-').map((s) => s.trim());
    if (parts.length !== 2) return null;
    if (!/^\d+$/.test(parts[0]) || !/^\d+$/.test(parts[1])) return null;
    const from = Number(parts[0]);
    const to = Number(parts[1]);
    if (from < 0 || to > 65535 || from > to) return null;
    return { raw, from, to };
  }

  if (!/^\d+$/.test(lower)) return null;
  const single = Number(lower);
  if (single < 0 || single > 65535) return null;
  return { raw, from: single, to: single };
}

export function portIntersects(a: PortInterval, b: PortInterval): boolean {
  return a.from <= b.to && b.from <= a.to;
}

export function portContains(outer: PortInterval, inner: PortInterval): boolean {
  return outer.from <= inner.from && outer.to >= inner.to;
}

export function isAnyPort(interval: PortInterval): boolean {
  return interval.from === 0 && interval.to === 65535;
}

export function normalizeProtocol(raw: string | number | undefined | null): Protocol | null {
  if (raw === undefined || raw === null) return 'any';
  const s = String(raw).trim().toLowerCase();
  if (s === '' || s === '-1' || s === 'all' || s === 'any' || s === '*') return 'any';
  if (s === 'tcp' || s === '6') return 'tcp';
  if (s === 'udp' || s === '17') return 'udp';
  if (s === 'icmp' || s === '1') return 'icmp';
  return null;
}

export function protocolIntersects(a: Protocol, b: Protocol): boolean {
  return a === 'any' || b === 'any' || a === b;
}

export function protocolContains(outer: Protocol, inner: Protocol): boolean {
  return outer === 'any' || outer === inner;
}

export function matchZoneByCidr(
  cidr: CidrRange,
  zones: Array<{ id: string; cidrs: string[] }>
): string | null {
  // Prefer exact containment inside the most specific (highest prefix) non-0.0.0.0/0 zone CIDR
  let bestContained: { id: string; prefix: number } | null = null;
  let bestOverlap: { id: string; overlapSize: number; prefix: number } | null = null;

  for (const zone of zones) {
    for (const rawZoneCidr of zone.cidrs) {
      const zc = parseCidr(rawZoneCidr);
      if (!zc) continue;
      if (zc.prefix === 0 && cidr.prefix > 0) continue;
      if (cidrContains(zc, cidr)) {
        if (!bestContained || zc.prefix > bestContained.prefix) {
          bestContained = { id: zone.id, prefix: zc.prefix };
        }
      } else if (cidrIntersects(zc, cidr)) {
        const inter = cidrIntersection(zc, cidr);
        const size = inter ? inter.end - inter.start + 1 : 0;
        if (!bestOverlap || size > bestOverlap.overlapSize) {
          bestOverlap = { id: zone.id, overlapSize: size, prefix: zc.prefix };
        }
      }
    }
  }

  if (bestContained) return bestContained.id;
  if (bestOverlap) return bestOverlap.id;
  return null;
}

export function matchingZonesByCidr(
  cidr: CidrRange,
  zones: Array<{ id: string; cidrs: string[] }>
): string[] {
  const matched = new Set<string>();
  for (const zone of zones) {
    for (const rawZoneCidr of zone.cidrs) {
      const zc = parseCidr(rawZoneCidr);
      if (!zc) continue;
      if (zc.prefix === 0 && cidr.prefix > 0) continue;
      if (cidrIntersects(zc, cidr)) {
        matched.add(zone.id);
      }
    }
  }
  return Array.from(matched);
}

// Pure-TypeScript FIPS 180-4 SHA-256 (works identically in Forge Node 24 and browser Custom UI)
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

export function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}
