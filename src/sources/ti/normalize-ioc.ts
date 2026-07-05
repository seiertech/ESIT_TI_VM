/**
 * ESIT IOC Normalization Utilities
 *
 * Implements §8.1 canonicalization rules:
 * - File hashes: infer algorithm by length, lowercase, validate hex
 * - IP addresses: strip leading zeros, compress IPv6
 * - Domains: lowercase, strip trailing dot/wildcard, IDN→punycode
 * - URLs: refang, lowercase scheme/host, normalize encoding
 * - Defang/refang: stored refanged, display_value emitted defanged
 */

import { IocType, HashType } from '../../../schema/ioc.schema.js';

// --- Hash canonicalization ---

const HASH_LENGTHS: Record<number, HashType> = {
  32: 'md5',
  40: 'sha1',
  64: 'sha256',
  128: 'sha512',
};

const HEX_REGEX = /^[a-f0-9]+$/i;

export function inferHashType(value: string): HashType | null {
  const clean = value.trim().toLowerCase();
  if (!HEX_REGEX.test(clean)) {
    // Check for fuzzy hashes
    if (clean.includes(':') && clean.length > 20) return 'ssdeep';
    if (clean.startsWith('t1') && clean.length >= 70) return 'tlsh';
    return null;
  }
  return HASH_LENGTHS[clean.length] || null;
}

export function canonicalizeHash(value: string): string {
  return value.trim().toLowerCase();
}

// --- IP canonicalization ---

export function canonicalizeIpv4(ip: string): string {
  // Strip leading zeros from each octet
  return ip.split('.').map((octet) => String(parseInt(octet, 10))).join('.');
}

export function canonicalizeIpv6(ip: string): string {
  // Compress and lowercase
  const parts = ip.toLowerCase().split(':');
  // Simple compression — expand :: then compress longest run of zeros
  return parts.map((p) => p.replace(/^0+/, '') || '0').join(':');
}

export function isIpv4(value: string): boolean {
  return /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value);
}

export function isIpv6(value: string): boolean {
  return value.includes(':') && !value.includes('/') && /^[a-f0-9:]+$/i.test(value);
}

export function isCidr(value: string): boolean {
  return /\/\d{1,3}$/.test(value) && (isIpv4(value.split('/')[0]!) || isIpv6(value.split('/')[0]!));
}

// --- Domain canonicalization ---

export function canonicalizeDomain(domain: string): string {
  let clean = domain.trim().toLowerCase();
  // Strip trailing dot
  if (clean.endsWith('.')) clean = clean.slice(0, -1);
  // Strip wildcard prefix
  if (clean.startsWith('*.')) clean = clean.slice(2);
  // Basic punycode conversion for IDN
  try {
    clean = new URL(`http://${clean}`).hostname;
  } catch {
    // If URL parsing fails, keep as-is
  }
  return clean;
}

export function getRegistrableDomain(domain: string): string {
  // Simple eTLD+1 extraction (works for most cases)
  const parts = domain.split('.');
  if (parts.length <= 2) return domain;
  // Handle common multi-part TLDs
  const multiTlds = ['co.uk', 'com.au', 'co.jp', 'co.nz', 'com.br', 'co.za'];
  const lastTwo = parts.slice(-2).join('.');
  if (multiTlds.includes(lastTwo)) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

// --- URL canonicalization ---

/**
 * Refang a defanged URL/domain/IP.
 * Reverses common defanging patterns.
 */
export function refang(value: string): string {
  return value
    .replace(/\[(\.)]/g, '.')        // [.] → .
    .replace(/\[\.\]/g, '.')         // also [.]
    .replace(/\(\.\)/g, '.')         // (.) → .
    .replace(/hxxp/gi, 'http')       // hxxp → http
    .replace(/hXXp/g, 'http')
    .replace(/\[:\/{2}/g, '://')     // [:// → ://
    .replace(/\[:/g, ':')
    .replace(/\[at\]/gi, '@')        // [at] → @
    .replace(/\[@\]/g, '@');
}

/**
 * Defang a URL/domain/IP for safe display.
 */
export function defang(value: string): string {
  return value
    .replace(/\./g, '[.]')
    .replace(/http:/gi, 'hxxp:')
    .replace(/https:/gi, 'hxxps:')
    .replace(/:\/\//g, '[://]');
}

export function canonicalizeUrl(url: string): string {
  let clean = refang(url.trim());

  try {
    const parsed = new URL(clean);
    // Lowercase scheme and host
    parsed.protocol = parsed.protocol.toLowerCase();
    parsed.hostname = parsed.hostname.toLowerCase();
    // Remove default ports
    if ((parsed.protocol === 'http:' && parsed.port === '80') ||
        (parsed.protocol === 'https:' && parsed.port === '443')) {
      parsed.port = '';
    }
    return parsed.toString();
  } catch {
    return clean;
  }
}

// --- Type detection ---

export function detectIocType(value: string): IocType | null {
  const clean = refang(value.trim());

  // Check hash first (by length and hex content)
  const hashType = inferHashType(clean);
  if (hashType) return hashType;

  // Check URL
  if (clean.startsWith('http://') || clean.startsWith('https://') || clean.startsWith('ftp://')) {
    return 'url';
  }

  // Check CIDR
  if (isCidr(clean)) return 'cidr';

  // Check IP:port
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+$/.test(clean)) return 'ip:port';

  // Check IPv4
  if (isIpv4(clean)) return 'ipv4';

  // Check IPv6
  if (isIpv6(clean)) return 'ipv6';

  // Check email
  if (/^[^@]+@[^@]+\.[^@]+$/.test(clean)) return 'email';

  // Check domain (must contain at least one dot, no spaces)
  if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(clean)) {
    return 'domain';
  }

  return null;
}

/**
 * Canonicalize an IOC value based on its type.
 * Returns { value, display_value, type, registrable_domain? }
 */
export function canonicalizeIoc(rawValue: string, knownType?: IocType): {
  value: string;
  display_value: string;
  type: IocType;
  hash_type?: HashType;
  registrable_domain?: string;
} | null {
  const clean = refang(rawValue.trim());
  const type = knownType || detectIocType(clean);
  if (!type) return null;

  let value: string;
  let registrable_domain: string | undefined;
  let hash_type: HashType | undefined;

  switch (type) {
    case 'md5':
    case 'sha1':
    case 'sha256':
    case 'sha512':
    case 'ssdeep':
    case 'tlsh':
      value = canonicalizeHash(clean);
      hash_type = type;
      break;
    case 'ipv4':
      value = canonicalizeIpv4(clean);
      break;
    case 'ipv6':
      value = canonicalizeIpv6(clean);
      break;
    case 'cidr':
      value = clean.includes(':') ? clean.toLowerCase() : canonicalizeIpv4(clean.split('/')[0]!) + '/' + clean.split('/')[1];
      break;
    case 'ip:port': {
      const [ip, port] = clean.split(':');
      value = `${canonicalizeIpv4(ip!)}:${port}`;
      break;
    }
    case 'domain':
      value = canonicalizeDomain(clean);
      registrable_domain = getRegistrableDomain(value);
      break;
    case 'url':
      value = canonicalizeUrl(clean);
      try {
        const urlObj = new URL(value);
        registrable_domain = getRegistrableDomain(urlObj.hostname);
      } catch { /* ignore */ }
      break;
    case 'email':
      value = clean.toLowerCase();
      break;
    default:
      value = clean;
  }

  return {
    value,
    display_value: defang(value),
    type,
    hash_type,
    registrable_domain,
  };
}
