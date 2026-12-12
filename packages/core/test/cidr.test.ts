import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  cidrContains,
  cidrIntersection,
  cidrIntersects,
  formatIpv4,
  isAnyPort,
  matchZoneByCidr,
  matchingZonesByCidr,
  normalizeProtocol,
  parseCidr,
  parseIpv4,
  parsePortRange,
  portContains,
  portIntersects,
  protocolContains,
  protocolIntersects,
  sha256Hex,
} from '../src/cidr';

describe('IPv4 and CIDR algebra', () => {
  it('parses valid IPv4 addresses and formats back identically', () => {
    expect(parseIpv4('0.0.0.0')).toBe(0);
    expect(parseIpv4('255.255.255.255')).toBe(0xffffffff);
    expect(formatIpv4(parseIpv4('10.20.4.12')!)).toBe('10.20.4.12');
    expect(formatIpv4(parseIpv4('203.0.113.44')!)).toBe('203.0.113.44');
  });

  it('rejects malformed IPv4 addresses and out-of-range octets', () => {
    expect(parseIpv4('256.0.0.1')).toBeNull();
    expect(parseIpv4('10.0.0')).toBeNull();
    expect(parseIpv4('10.0.0.1.2')).toBeNull();
    expect(parseIpv4('pl-09f8a12b')).toBeNull();
    expect(parseIpv4('::/0')).toBeNull();
  });

  it('canonicalizes host bits in CIDRs and handles bare IPs and any/*', () => {
    const c = parseCidr('10.20.4.12/24')!;
    expect(c.canonical).toBe('10.20.4.0/24');
    expect(c.hostCount).toBe(256);

    const host = parseCidr('10.20.4.12')!;
    expect(host.canonical).toBe('10.20.4.12/32');
    expect(host.hostCount).toBe(1);

    const anyCidr = parseCidr('any')!;
    expect(anyCidr.canonical).toBe('0.0.0.0/0');
    expect(anyCidr.hostCount).toBe(4294967296);

    expect(parseCidr('10.0.0.0/33')).toBeNull();
    expect(parseCidr('10.0.0.0/-1')).toBeNull();
    expect(parseCidr('')).toBeNull();
  });

  it('computes exact CIDR containment, overlap, and intersection', () => {
    const vpc = parseCidr('10.10.0.0/16')!;
    const bastion = parseCidr('10.10.2.0/24')!;
    const host = parseCidr('10.10.2.10/32')!;
    const app = parseCidr('10.10.20.14/32')!;
    const ehr = parseCidr('10.40.8.0/24')!;

    expect(cidrContains(vpc, bastion)).toBe(true);
    expect(cidrContains(vpc, host)).toBe(true);
    expect(cidrContains(bastion, host)).toBe(true);
    expect(cidrContains(bastion, app)).toBe(false);
    expect(cidrIntersects(vpc, bastion)).toBe(true);
    expect(cidrIntersects(app, bastion)).toBe(false);
    expect(cidrIntersects(vpc, ehr)).toBe(false);

    const inter = cidrIntersection(vpc, bastion)!;
    expect(formatIpv4(inter.start)).toBe('10.10.2.0');
    expect(formatIpv4(inter.end)).toBe('10.10.2.255');
    expect(cidrIntersection(vpc, ehr)).toBeNull();
  });

  it('maps CIDRs to the most specific zone and detects multi-zone /16 overlaps', () => {
    const zones = [
      { id: 'bastion', cidrs: ['10.10.2.0/24'] },
      { id: 'app', cidrs: ['10.10.20.0/24'] },
      { id: 'vpc_wide', cidrs: ['10.10.0.0/16'] },
    ];
    expect(matchZoneByCidr(parseCidr('10.10.2.10/32')!, zones)).toBe('bastion');
    expect(matchZoneByCidr(parseCidr('10.10.20.14/32')!, zones)).toBe('app');
    expect(matchingZonesByCidr(parseCidr('10.10.0.0/16')!, zones).sort()).toEqual([
      'app',
      'bastion',
      'vpc_wide',
    ]);

    const withInternet = [...zones, { id: 'external_internet', cidrs: ['0.0.0.0/0'] }];
    expect(matchZoneByCidr(parseCidr('10.10.0.0/16')!, withInternet)).toBe('vpc_wide');
    expect(matchingZonesByCidr(parseCidr('10.10.0.0/16')!, withInternet)).not.toContain('external_internet');
  });

  it('parses port intervals and evaluates protocol/port containment', () => {
    const p443 = parsePortRange('443')!;
    const pRange = parsePortRange('400-500')!;
    const pAny = parsePortRange('any')!;

    expect(portContains(pRange, p443)).toBe(true);
    expect(portContains(p443, pRange)).toBe(false);
    expect(portContains(pAny, pRange)).toBe(true);
    expect(isAnyPort(pAny)).toBe(true);
    expect(isAnyPort(p443)).toBe(false);
    expect(portIntersects(parsePortRange('500-600')!, pRange)).toBe(true);
    expect(portIntersects(parsePortRange('501-600')!, pRange)).toBe(false);
    expect(parsePortRange('70000')).toBeNull();
    expect(parsePortRange('500-400')).toBeNull();
    expect(parsePortRange('https')).toBeNull();

    expect(normalizeProtocol('-1')).toBe('any');
    expect(normalizeProtocol('6')).toBe('tcp');
    expect(normalizeProtocol('17')).toBe('udp');
    expect(protocolContains('any', 'tcp')).toBe(true);
    expect(protocolContains('tcp', 'any')).toBe(false);
    expect(protocolIntersects('tcp', 'udp')).toBe(false);
  });

  it('matches Node crypto SHA-256 bit-for-bit across empty, ASCII, UTF-8, and long payloads', () => {
    const samples = [
      '',
      'abc',
      'zonediff-canonical-payload-10.10.0.0/16->10.40.8.20/32',
      'UTF-8 check: Δ1 segmentation proof — 100%',
      JSON.stringify({ rules: Array.from({ length: 40 }, (_, i) => ({ id: i, cidr: `10.0.${i}.0/24` })) }),
    ];
    for (const s of samples) {
      const expected = createHash('sha256').update(s, 'utf8').digest('hex');
      expect(sha256Hex(s)).toBe(expected);
    }
  });
});
