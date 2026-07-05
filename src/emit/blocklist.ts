/**
 * ESIT Blocklist Emitter
 *
 * Generates flat blocklist files from IOC records for network devices,
 * firewalls, and proxy servers.
 *
 * Output formats:
 * - Plain text (one indicator per line)
 * - Grouped by type (IP, domain, URL)
 */

import { writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { IocRecord } from '../../schema/ioc.schema.js';
import { createLogger } from '../common/logger.js';

const log = createLogger('blocklist');

export interface BlocklistOptions {
  /** Minimum confidence threshold (0-100) */
  minConfidence?: number;
  /** Only include confirmed status */
  confirmedOnly?: boolean;
  /** Maximum entries per list */
  maxEntries?: number;
}

const DEFAULT_OPTIONS: Required<BlocklistOptions> = {
  minConfidence: 70,
  confirmedOnly: false,
  maxEntries: 10_000,
};

/**
 * Generate all blocklist files from the IOC record set.
 */
export function emitBlocklists(
  outDir: string,
  records: Map<string, IocRecord>,
  options?: BlocklistOptions
): void {
  const opts = { ...DEFAULT_OPTIONS, ...options };
  if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });

  // Filter records by confidence threshold
  const filtered = Array.from(records.values()).filter((r) => {
    if (opts.confirmedOnly && r.status !== 'confirmed') return false;
    if (r.confidence !== undefined && r.confidence < opts.minConfidence) return false;
    return true;
  });

  // Group by type
  const ipv4List: string[] = [];
  const ipv6List: string[] = [];
  const domainList: string[] = [];
  const urlList: string[] = [];
  const hashList: string[] = [];
  const cidrList: string[] = [];

  for (const record of filtered) {
    switch (record.type) {
      case 'ipv4':
      case 'ip:port':
        ipv4List.push(record.value);
        break;
      case 'ipv6':
        ipv6List.push(record.value);
        break;
      case 'domain':
        domainList.push(record.value);
        break;
      case 'url':
        urlList.push(record.value);
        break;
      case 'sha256':
      case 'sha1':
      case 'md5':
        hashList.push(record.value);
        break;
      case 'cidr':
        cidrList.push(record.value);
        break;
    }
  }

  // Write blocklist files
  const header = `# ESIT Threat Intelligence Blocklist\n# Generated: ${new Date().toISOString()}\n# Minimum confidence: ${opts.minConfidence}%\n#\n`;

  if (ipv4List.length > 0) {
    writeBlocklistFile(`${outDir}/blocklist-ipv4.txt`, ipv4List, opts.maxEntries, header);
  }
  if (ipv6List.length > 0) {
    writeBlocklistFile(`${outDir}/blocklist-ipv6.txt`, ipv6List, opts.maxEntries, header);
  }
  if (domainList.length > 0) {
    writeBlocklistFile(`${outDir}/blocklist-domains.txt`, domainList, opts.maxEntries, header);
  }
  if (urlList.length > 0) {
    writeBlocklistFile(`${outDir}/blocklist-urls.txt`, urlList, opts.maxEntries, header);
  }
  if (hashList.length > 0) {
    writeBlocklistFile(`${outDir}/blocklist-hashes.txt`, hashList, opts.maxEntries, header);
  }
  if (cidrList.length > 0) {
    writeBlocklistFile(`${outDir}/blocklist-cidr.txt`, cidrList, opts.maxEntries, header);
  }

  // Combined IP blocklist (IPv4 + CIDR)
  const allIps = [...ipv4List, ...cidrList];
  if (allIps.length > 0) {
    writeBlocklistFile(`${outDir}/blocklist-network.txt`, allIps, opts.maxEntries, header);
  }

  log.info(`Emitted blocklists: ${ipv4List.length} IPs, ${domainList.length} domains, ${urlList.length} URLs, ${hashList.length} hashes, ${cidrList.length} CIDRs`);
}

function writeBlocklistFile(path: string, entries: string[], maxEntries: number, header: string): void {
  const dir = dirname(path);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });

  const truncated = entries.slice(0, maxEntries);
  const content = header + `# Entries: ${truncated.length}\n\n` + truncated.join('\n') + '\n';
  writeFileSync(path, content, 'utf-8');
  log.info(`Wrote ${truncated.length} entries to ${path}`);
}
