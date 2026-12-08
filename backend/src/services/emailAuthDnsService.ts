import { Resolver } from 'node:dns/promises';
import net from 'node:net';

export interface DnsAuthCheckResult {
  spf: {
    checked: boolean;
    domain: string;
    record_found: boolean;
    record?: string;
    evaluated_status?: string;
    explanation: string;
  };
  dkim: {
    checked: boolean;
    domain?: string;
    selector?: string;
    record_found: boolean;
    record?: string;
    explanation: string;
  };
  dmarc: {
    checked: boolean;
    domain: string;
    record_found: boolean;
    policy?: string;
    record?: string;
    evaluated_status?: string;
    explanation: string;
  };
}

const RESERVED_TLDS = new Set(['example', 'test', 'invalid', 'localhost', 'local']);

const extractDomainFromAddress = (value?: string): string => {
  if (!value) return '';
  const match = value.match(/<[^<>]*@([^<>\s]+)>|[^<>\s@]+@([^<>\s]+)/);
  const raw = (match?.[1] || match?.[2] || '').trim().replace(/[.,;:>]+$/, '').toLowerCase();
  return /^[a-z0-9.-]+\.[a-z]{2,63}$/.test(raw) ? raw : '';
};

const isReservedTestDomain = (domain: string): boolean => {
  if (!domain) return true;
  const parts = domain.split('.');
  const tld = parts[parts.length - 1];
  return RESERVED_TLDS.has(tld) || parts.includes('example');
};

const withTimeout = <T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> =>
  new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(fallback);
      }
    }, ms);
    promise
      .then((val) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(val);
        }
      })
      .catch(() => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(fallback);
        }
      });
  });

const resolveTxtJoined = async (resolver: Resolver, hostname: string): Promise<string[]> => {
  const records = await withTimeout(resolver.resolveTxt(hostname), 2500, [] as string[][]);
  return records.map((chunks) => chunks.join(''));
};

const ipMatchesCidr = (ip: string, cidrOrIp: string): boolean => {
  const [network, prefixStr] = cidrOrIp.split('/');
  const ipVersion = net.isIP(ip);
  const netVersion = net.isIP(network);
  if (!ipVersion || ipVersion !== netVersion) return false;

  const blockList = new net.BlockList();
  const type = netVersion === 4 ? 'ipv4' : 'ipv6';
  const maxPrefix = netVersion === 4 ? 32 : 128;
  const prefix = prefixStr !== undefined ? Number(prefixStr) : maxPrefix;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) return false;

  try {
    blockList.addSubnet(network, prefix, type);
    return blockList.check(ip, type);
  } catch {
    return false;
  }
};

const qualifierToSpfStatus = (qualifier: string): string => {
  if (qualifier === '-') return 'FAIL';
  if (qualifier === '~') return 'SOFTFAIL';
  if (qualifier === '?') return 'NEUTRAL';
  return 'PASS';
};

const evaluateSpfAgainstIp = async (
  resolver: Resolver,
  domain: string,
  ip: string,
  depth = 0
): Promise<{ status: string; record?: string; reason: string }> => {
  if (depth > 4) {
    return { status: 'PERMERROR', reason: 'SPF lookup exceeded maximum include recursion depth.' };
  }

  const txtRecords = await resolveTxtJoined(resolver, domain);
  const spfRecord = txtRecords.find((item) => /^v=spf1(?:\s|$)/i.test(item.trim()));
  if (!spfRecord) {
    return {
      status: depth === 0 ? 'NONE' : 'NEUTRAL',
      reason: `No v=spf1 DNS TXT record published for ${domain}.`
    };
  }

  const tokens = spfRecord.trim().split(/\s+/).slice(1);
  for (const rawToken of tokens) {
    const match = rawToken.match(/^([+\-~?])?(.*)$/);
    if (!match) continue;
    const qualifier = match[1] || '+';
    const mechanism = match[2];
    const lower = mechanism.toLowerCase();

    if (lower.startsWith('ip4:') || lower.startsWith('ip6:')) {
      const target = mechanism.slice(4);
      if (ipMatchesCidr(ip, target)) {
        return {
          status: qualifierToSpfStatus(qualifier),
          record: spfRecord,
          reason: `Sender IP ${ip} matched ${rawToken} in ${domain} SPF record.`
        };
      }
    } else if (lower === 'a' || lower.startsWith('a:')) {
      const targetHost = lower.startsWith('a:') ? mechanism.slice(2).split('/')[0] : domain;
      const ips = [
        ...(await withTimeout(resolver.resolve4(targetHost), 2000, [] as string[])),
        ...(await withTimeout(resolver.resolve6(targetHost), 2000, [] as string[]))
      ];
      if (ips.includes(ip)) {
        return {
          status: qualifierToSpfStatus(qualifier),
          record: spfRecord,
          reason: `Sender IP ${ip} matched A/AAAA record for ${targetHost}.`
        };
      }
    } else if (lower === 'mx' || lower.startsWith('mx:')) {
      const targetHost = lower.startsWith('mx:') ? mechanism.slice(3).split('/')[0] : domain;
      const mxList = await withTimeout(resolver.resolveMx(targetHost), 2000, [] as Array<{ exchange: string }>);
      for (const mx of mxList.slice(0, 4)) {
        const ips = [
          ...(await withTimeout(resolver.resolve4(mx.exchange), 1500, [] as string[])),
          ...(await withTimeout(resolver.resolve6(mx.exchange), 1500, [] as string[]))
        ];
        if (ips.includes(ip)) {
          return {
            status: qualifierToSpfStatus(qualifier),
            record: spfRecord,
            reason: `Sender IP ${ip} matched MX host ${mx.exchange} for ${targetHost}.`
          };
        }
      }
    } else if (lower.startsWith('include:')) {
      const includedDomain = mechanism.slice(8).trim().toLowerCase();
      if (includedDomain && !isReservedTestDomain(includedDomain)) {
        const sub = await evaluateSpfAgainstIp(resolver, includedDomain, ip, depth + 1);
        if (sub.status === 'PASS') {
          return {
            status: qualifierToSpfStatus(qualifier),
            record: spfRecord,
            reason: `Sender IP ${ip} authorized via include:${includedDomain}.`
          };
        }
      }
    } else if (lower === 'all') {
      return {
        status: qualifierToSpfStatus(qualifier),
        record: spfRecord,
        reason: `Sender IP ${ip} fell through to '${rawToken}' policy in ${domain} SPF record.`
      };
    }
  }

  return {
    status: 'NEUTRAL',
    record: spfRecord,
    reason: `Sender IP ${ip} did not match any explicit mechanism in ${domain} SPF record.`
  };
};

const parseDkimTags = (dkimHeader?: string): { domain?: string; selector?: string } => {
  if (!dkimHeader) return {};
  const dMatch = dkimHeader.match(/(?:^|[;\s])d\s*=\s*([a-z0-9.-]+)/i);
  const sMatch = dkimHeader.match(/(?:^|[;\s])s\s*=\s*([a-z0-9._-]+)/i);
  return {
    domain: dMatch?.[1]?.toLowerCase(),
    selector: sMatch?.[1]
  };
};

export class EmailAuthDnsService {
  /**
   * Perform live DNS SPF/DKIM/DMARC lookups and fill in real evaluated states when
   * email headers omit Authentication-Results (without ever fabricating PASS/FAIL).
   */
  public static async evaluateDnsAuth(parsedResult: Record<string, any>): Promise<void> {
    if (process.env.DISABLE_LIVE_DNS_AUTH === 'true') return;

    const metadata = parsedResult.metadata || {};
    const authHeaders = parsedResult.auth_headers || {};
    const reported = authHeaders.reported_status || {};
    const statusEvidence = authHeaders.status_evidence || {};
    const statusExplanations = authHeaders.status_explanations || {};

    const fromDomain = extractDomainFromAddress(metadata.sender_email || metadata.sender);
    const returnPathDomain = extractDomainFromAddress(metadata.return_path);
    const spfDomain = returnPathDomain || fromDomain;
    const originatingIp = typeof metadata.originating_ip === 'string' ? metadata.originating_ip.trim() : '';
    const hasPublicIp = Boolean(originatingIp && net.isIP(originatingIp) !== 0);

    const resolver = new Resolver();
    const dnsChecks: DnsAuthCheckResult = {
      spf: {
        checked: false,
        domain: spfDomain,
        record_found: false,
        explanation: 'SPF DNS check was not run.'
      },
      dkim: {
        checked: false,
        record_found: false,
        explanation: 'No DKIM-Signature header present.'
      },
      dmarc: {
        checked: false,
        domain: fromDomain,
        record_found: false,
        explanation: 'DMARC DNS check was not run.'
      }
    };

    // 1. SPF DNS check & live IP evaluation (skip reserved test/example domains)
    if (spfDomain && !isReservedTestDomain(spfDomain)) {
      const spfTxt = await resolveTxtJoined(resolver, spfDomain);
      const spfRecord = spfTxt.find((item) => /^v=spf1(?:\s|$)/i.test(item.trim()));
      dnsChecks.spf.checked = true;
      dnsChecks.spf.record_found = Boolean(spfRecord);
      if (spfRecord) dnsChecks.spf.record = spfRecord;

      if (hasPublicIp && spfRecord) {
        const evalRes = await evaluateSpfAgainstIp(resolver, spfDomain, originatingIp);
        dnsChecks.spf.evaluated_status = evalRes.status;
        dnsChecks.spf.explanation = evalRes.reason;

        if (!reported.spf || reported.spf === 'NOT EVALUATED' || reported.spf === 'NOT_RECORDED') {
          reported.spf = evalRes.status;
          statusEvidence.spf = {
            source_header: 'Live DNS SPF Lookup',
            evidence: `${spfDomain} TXT "${spfRecord}" evaluated against IP ${originatingIp}`
          };
          statusExplanations.spf = `Evaluated via live DNS SPF lookup: ${evalRes.reason}`;
        }
      } else if (!spfRecord) {
        dnsChecks.spf.explanation = `No v=spf1 TXT record is published in DNS for ${spfDomain}.`;
      } else {
        dnsChecks.spf.explanation = `Domain ${spfDomain} publishes an SPF record (${spfRecord}), but sender IP was absent in supplied headers (e.g. webmail DOM scan), so IP authorization remains NOT EVALUATED.`;
      }
    }

    // 2. DKIM selector DNS public key check
    const { domain: dkimDomain, selector: dkimSelector } = parseDkimTags(authHeaders.dkim_header);
    if (authHeaders.dkim_signature && dkimDomain && dkimSelector && !isReservedTestDomain(dkimDomain)) {
      const dkimHost = `${dkimSelector}._domainkey.${dkimDomain}`;
      const dkimTxt = await resolveTxtJoined(resolver, dkimHost);
      const dkimRecord = dkimTxt.find((item) => /v=DKIM1|p=/i.test(item));
      dnsChecks.dkim = {
        checked: true,
        domain: dkimDomain,
        selector: dkimSelector,
        record_found: Boolean(dkimRecord),
        ...(dkimRecord ? { record: dkimRecord.slice(0, 220) } : {}),
        explanation: dkimRecord
          ? `Published DKIM public key found in DNS at ${dkimHost}.`
          : `No DKIM public key record found at ${dkimHost}.`
      };
      if ((!reported.dkim || reported.dkim === 'NOT EVALUATED') && !dkimRecord) {
        reported.dkim = 'FAIL';
        statusEvidence.dkim = {
          source_header: 'Live DNS DKIM Selector Lookup',
          evidence: `No DKIM key record found at ${dkimHost}`
        };
        statusExplanations.dkim = `DKIM-Signature references selector '${dkimSelector}' on ${dkimDomain}, but no public key exists in DNS.`;
      } else if ((!reported.dkim || reported.dkim === 'NOT EVALUATED') && dkimRecord) {
        statusExplanations.dkim = `DKIM-Signature is present and selector '${dkimSelector}._domainkey.${dkimDomain}' has a valid DNS public key; full body-hash signature verification requires original MTA Authentication-Results.`;
      }
    }

    // 3. DMARC DNS policy lookup & alignment check
    if (fromDomain && !isReservedTestDomain(fromDomain)) {
      const dmarcHost = `_dmarc.${fromDomain}`;
      const dmarcTxt = await resolveTxtJoined(resolver, dmarcHost);
      const dmarcRecord = dmarcTxt.find((item) => /^v=DMARC1(?:\s|;|$)/i.test(item.trim()));
      const policyMatch = dmarcRecord?.match(/(?:^|[;\s])p\s*=\s*(none|quarantine|reject)/i);
      const policy = policyMatch?.[1]?.toLowerCase();

      dnsChecks.dmarc = {
        checked: true,
        domain: fromDomain,
        record_found: Boolean(dmarcRecord),
        ...(policy ? { policy } : {}),
        ...(dmarcRecord ? { record: dmarcRecord } : {}),
        explanation: dmarcRecord
          ? `Published DMARC policy found at ${dmarcHost} (p=${policy || 'unspecified'}).`
          : `No DMARC TXT record published at ${dmarcHost}.`
      };

      if (!reported.dmarc || reported.dmarc === 'NOT EVALUATED' || reported.dmarc === 'NOT_RECORDED') {
        const spfUpper = String(reported.spf || '').toUpperCase();
        const dkimUpper = String(reported.dkim || '').toUpperCase();
        const spfAligned = spfUpper === 'PASS' && (!returnPathDomain || returnPathDomain === fromDomain || returnPathDomain.endsWith(`.${fromDomain}`));
        const dkimAligned = dkimUpper === 'PASS' && (!dkimDomain || dkimDomain === fromDomain || dkimDomain.endsWith(`.${fromDomain}`));

        if (!dmarcRecord) {
          // Keep reported.dmarc as NOT EVALUATED when no _dmarc policy record is published in DNS.
          statusExplanations.dmarc = `No DMARC policy record found in DNS at ${dmarcHost} (and no Authentication-Results DMARC header was supplied).`;
        } else if (spfAligned || dkimAligned) {
          reported.dmarc = 'PASS';
          dnsChecks.dmarc.evaluated_status = 'PASS';
          statusEvidence.dmarc = {
            source_header: 'Live DNS DMARC + Alignment Check',
            evidence: `${dmarcHost} (${dmarcRecord}); aligned ${spfAligned ? 'SPF' : 'DKIM'} PASS`
          };
          statusExplanations.dmarc = `Evaluated via live DNS DMARC policy (p=${policy || 'none'}) with aligned ${spfAligned ? 'SPF' : 'DKIM'} PASS.`;
        } else if ((spfUpper === 'FAIL' || spfUpper === 'SOFTFAIL') && dkimUpper !== 'PASS') {
          reported.dmarc = 'FAIL';
          dnsChecks.dmarc.evaluated_status = 'FAIL';
          statusEvidence.dmarc = {
            source_header: 'Live DNS DMARC + Alignment Check',
            evidence: `${dmarcHost} (${dmarcRecord}); SPF=${spfUpper} without aligned DKIM PASS`
          };
          statusExplanations.dmarc = `Evaluated via live DNS DMARC policy (p=${policy || 'none'}): SPF did not pass with alignment and no aligned DKIM PASS is present.`;
        } else {
          statusExplanations.dmarc = `Published DMARC policy found at ${dmarcHost} (p=${policy || 'none'}), but SPF/DKIM IP or cryptographic results were unavailable to complete alignment.`;
        }
      }
    }

    authHeaders.reported_status = reported;
    authHeaders.status_evidence = statusEvidence;
    authHeaders.status_explanations = statusExplanations;
    authHeaders.dns_checks = dnsChecks;
    parsedResult.auth_headers = authHeaders;
  }
}
