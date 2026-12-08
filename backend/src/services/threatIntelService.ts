import axios from 'axios';
import net from 'net';
import tls from 'tls';

export interface ThreatIntelResult {
  provider: string;
  status: 'CONFIGURED' | 'UNCONFIGURED' | 'UNAVAILABLE' | 'COMPLETED';
  checked: boolean;
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN' | 'NO_DATA';
  detections: number;
  total_engines: number;
  details?: any;
  notice?: string;
  lookup_time: string;
}

interface UrlReputationLookup {
  url: string;
  normalized_url: string;
  provider: string;
  status: ThreatIntelResult['status'] | 'NOT_CHECKED';
  checked: boolean;
  verdict: ThreatIntelResult['verdict'];
  detections: number;
  total_engines: number;
  notice?: string;
  details?: any;
  lookup_time: string;
}

const URL_REPUTATION_STATUS = {
  status: 'NOT_CHECKED',
  checked: false,
  provider: 'VirusTotal v3',
  notice: 'VirusTotal URL reputation was not checked because VIRUSTOTAL_API_KEY is not configured. Local URL heuristics are reported separately.'
};

export class ThreatIntelService {
  private static readonly MAX_URL_LOOKUPS_PER_ANALYSIS = 5;

  private static get vtApiKey(): string {
    return process.env.VIRUSTOTAL_API_KEY || '';
  }

  /**
   * Check a file SHA-256 hash against VirusTotal v3 API.
   * Performs reputation lookup ONLY by hash - never uploads raw files.
   */
  public static async checkHashVirusTotal(sha256: string): Promise<ThreatIntelResult> {
    const timestamp = new Date().toISOString();

    if (!this.vtApiKey) {
      return {
        provider: 'VirusTotal v3',
        status: 'UNCONFIGURED',
        checked: false,
        verdict: 'UNKNOWN',
        detections: 0,
        total_engines: 0,
        lookup_time: timestamp,
        notice: 'VirusTotal API key is not configured in server environment (VIRUSTOTAL_API_KEY). Local heuristic and ML analysis active.'
      };
    }

    try {
      const response = await axios.get(`https://www.virustotal.com/api/v3/files/${sha256}`, {
        headers: { 'x-apikey': this.vtApiKey },
        timeout: 4000
      });

      const stats = response.data?.data?.attributes?.last_analysis_stats || {};
      const malicious = stats.malicious || 0;
      const suspicious = stats.suspicious || 0;
      const total = Object.values(stats).reduce((a: any, b: any) => (Number(a) || 0) + (Number(b) || 0), 0) as number;

      let verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN' = 'CLEAN';
      if (malicious > 2) verdict = 'MALICIOUS';
      else if (malicious > 0 || suspicious > 1) verdict = 'SUSPICIOUS';

      return {
        provider: 'VirusTotal v3',
        status: 'COMPLETED',
        checked: true,
        verdict,
        detections: malicious + suspicious,
        total_engines: total,
        details: {
          stats,
          names: response.data?.data?.attributes?.names || []
        },
        lookup_time: timestamp
      };
    } catch (err: any) {
      const isNotFound = err.response?.status === 404;
      return {
        provider: 'VirusTotal v3',
        status: isNotFound ? 'COMPLETED' : 'UNAVAILABLE',
        checked: true,
        verdict: isNotFound ? 'NO_DATA' : 'UNKNOWN',
        detections: 0,
        total_engines: 0,
        notice: isNotFound
          ? 'Hash not previously seen in VirusTotal database.'
          : `External provider request failed: ${err.message || 'Timeout/Network error'}`,
        lookup_time: timestamp
      };
    }
  }

  /**
   * Retrieve an existing VirusTotal URL report without submitting the URL for scanning.
   */
  public static async checkUrlVirusTotal(
    url: string,
    normalizedUrl: string
  ): Promise<UrlReputationLookup> {
    const timestamp = new Date().toISOString();
    const result = (
      status: ThreatIntelResult['status'],
      checked: boolean,
      verdict: ThreatIntelResult['verdict'],
      detections: number,
      totalEngines: number,
      notice?: string,
      details?: any
    ): UrlReputationLookup => ({
      url,
      normalized_url: normalizedUrl,
      provider: 'VirusTotal v3',
      status,
      checked,
      verdict,
      detections,
      total_engines: totalEngines,
      lookup_time: timestamp,
      ...(notice ? { notice } : {}),
      ...(details ? { details } : {})
    });

    if (!this.vtApiKey) {
      return result(
        'UNCONFIGURED',
        false,
        'UNKNOWN',
        0,
        0,
        'No VirusTotal request was made because VIRUSTOTAL_API_KEY is not configured.'
      );
    }

    const urlId = Buffer.from(normalizedUrl, 'utf8')
      .toString('base64')
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');

    try {
      const response = await axios.get(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        headers: { 'x-apikey': this.vtApiKey },
        timeout: 3500
      });
      const attributes = response.data?.data?.attributes || {};
      const stats = attributes.last_analysis_stats || {};
      const malicious = Number(stats.malicious) || 0;
      const suspicious = Number(stats.suspicious) || 0;
      const total = Object.values(stats).reduce(
        (sum: number, value: any) => sum + (Number(value) || 0),
        0
      );
      const verdict: ThreatIntelResult['verdict'] =
        malicious > 2 ? 'MALICIOUS'
          : malicious > 0 || suspicious > 1 ? 'SUSPICIOUS'
            : total > 0 ? 'CLEAN' : 'NO_DATA';

      return result(
        'COMPLETED',
        true,
        verdict,
        malicious + suspicious,
        total,
        verdict === 'NO_DATA'
          ? 'VirusTotal returned a URL record without usable engine results.'
          : 'This is an external provider report, not independent confirmation of maliciousness.',
        { stats, reputation: attributes.reputation, last_analysis_date: attributes.last_analysis_date }
      );
    } catch (err: any) {
      const status = err.response?.status;
      const notFound = status === 404;
      const rateLimited = status === 429;
      const unavailableNotice = rateLimited
        ? 'VirusTotal rate limit reached; no URL reputation verdict is available.'
        : status === 401 || status === 403
          ? 'VirusTotal rejected the configured API key; no URL reputation verdict is available.'
          : `VirusTotal URL lookup failed${status ? ` (HTTP ${status})` : ''}; heuristic findings remain separate.`;

      return result(
        notFound ? 'COMPLETED' : 'UNAVAILABLE',
        true,
        notFound ? 'NO_DATA' : 'UNKNOWN',
        0,
        0,
        notFound ? 'No existing VirusTotal URL report was found.' : unavailableNotice
      );
    }
  }

  /**
   * Retrieve an existing VirusTotal domain report without submitting anything.
   */
  public static async checkDomainVirusTotal(hostname: string): Promise<ThreatIntelResult & { domain: string }> {
    const timestamp = new Date().toISOString();
    const domain = hostname.trim().toLowerCase();

    if (!this.vtApiKey || !domain || net.isIP(domain) !== 0) {
      return {
        domain,
        provider: 'VirusTotal v3',
        status: !this.vtApiKey ? 'UNCONFIGURED' : 'COMPLETED',
        checked: false,
        verdict: !this.vtApiKey ? 'UNKNOWN' : 'NO_DATA',
        detections: 0,
        total_engines: 0,
        lookup_time: timestamp,
        notice: !this.vtApiKey
          ? 'Domain reputation was not checked because VIRUSTOTAL_API_KEY is not configured.'
          : 'Host is an IP address or invalid domain; domain lookup skipped.'
      };
    }

    try {
      const response = await axios.get(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
        headers: { 'x-apikey': this.vtApiKey },
        timeout: 3500
      });
      const attributes = response.data?.data?.attributes || {};
      const stats = attributes.last_analysis_stats || {};
      const malicious = Number(stats.malicious) || 0;
      const suspicious = Number(stats.suspicious) || 0;
      const total = Object.values(stats).reduce(
        (sum: number, value: any) => sum + (Number(value) || 0),
        0
      );
      const verdict: ThreatIntelResult['verdict'] =
        malicious > 2 ? 'MALICIOUS'
          : malicious > 0 || suspicious > 1 ? 'SUSPICIOUS'
            : total > 0 ? 'CLEAN' : 'NO_DATA';

      return {
        domain,
        provider: 'VirusTotal v3',
        status: 'COMPLETED',
        checked: true,
        verdict,
        detections: malicious + suspicious,
        total_engines: total,
        details: {
          reputation: attributes.reputation,
          categories: attributes.categories || {},
          registrar: attributes.registrar || ''
        },
        notice: 'External domain reputation report; not independent confirmation.',
        lookup_time: timestamp
      };
    } catch (err: any) {
      const status = err.response?.status;
      const notFound = status === 404;
      return {
        domain,
        provider: 'VirusTotal v3',
        status: notFound ? 'COMPLETED' : 'UNAVAILABLE',
        checked: true,
        verdict: notFound ? 'NO_DATA' : 'UNKNOWN',
        detections: 0,
        total_engines: 0,
        notice: notFound
          ? 'No existing VirusTotal domain report was found.'
          : `Domain reputation lookup failed${status ? ` (HTTP ${status})` : ''}.`,
        lookup_time: timestamp
      };
    }
  }

  /**
   * Perform passive TLS certificate handshake inspection for HTTPS hosts when explicitly enabled.
   */
  public static async inspectTlsCertificate(hostname: string): Promise<Record<string, any>> {
    const timestamp = new Date().toISOString();
    const cleanHost = hostname.trim().toLowerCase();

    if (process.env.ENABLE_TLS_INSPECTION !== 'true') {
      return {
        hostname: cleanHost,
        status: 'NOT_CHECKED',
        checked: false,
        notice: 'Live TLS certificate inspection was not performed (ENABLE_TLS_INSPECTION is disabled for offline/passive safety).',
        lookup_time: timestamp
      };
    }

    if (!cleanHost || net.isIP(cleanHost) !== 0) {
      return {
        hostname: cleanHost,
        status: 'NOT_CHECKED',
        checked: false,
        notice: 'TLS hostname inspection skipped for IP literal or empty host.',
        lookup_time: timestamp
      };
    }

    return new Promise((resolve) => {
      let settled = false;
      const finish = (payload: Record<string, any>) => {
        if (settled) return;
        settled = true;
        resolve(payload);
      };

      const socket = tls.connect(
        {
          host: cleanHost,
          port: 443,
          servername: cleanHost,
          rejectUnauthorized: false,
          timeout: 2500
        },
        () => {
          try {
            const cert = socket.getPeerCertificate();
            const authorized = socket.authorized;
            const authorizationError = socket.authorizationError ? String(socket.authorizationError) : undefined;
            socket.end();
            if (!cert || Object.keys(cert).length === 0) {
              finish({
                hostname: cleanHost,
                status: 'UNAVAILABLE',
                checked: true,
                notice: 'No peer TLS certificate was returned during handshake.',
                lookup_time: timestamp
              });
              return;
            }
            finish({
              hostname: cleanHost,
              status: 'COMPLETED',
              checked: true,
              authorized,
              authorization_error: authorizationError || null,
              subject: cert.subject?.CN || '',
              issuer: cert.issuer?.O || cert.issuer?.CN || '',
              valid_from: cert.valid_from || '',
              valid_to: cert.valid_to || '',
              fingerprint256: cert.fingerprint256 || '',
              lookup_time: timestamp
            });
          } catch (err: any) {
            socket.destroy();
            finish({
              hostname: cleanHost,
              status: 'UNAVAILABLE',
              checked: false,
              notice: `TLS inspection error: ${err?.message || 'Unknown error'}`,
              lookup_time: timestamp
            });
          }
        }
      );

      socket.on('timeout', () => {
        socket.destroy();
        finish({
          hostname: cleanHost,
          status: 'UNAVAILABLE',
          checked: false,
          notice: 'TLS handshake timed out after 2.5s.',
          lookup_time: timestamp
        });
      });

      socket.on('error', (err: Error) => {
        socket.destroy();
        finish({
          hostname: cleanHost,
          status: 'UNAVAILABLE',
          checked: false,
          notice: `TLS handshake failed: ${err.message}`,
          lookup_time: timestamp
        });
      });
    });
  }

  /**
   * Aggregate threat intelligence checks across email attachments and indicators
   */
  public static async queryExternalIntel(
    emailSha256: string,
    attachments: Array<{ sha256: string }>,
    urls: Array<{ url: string; normalized_url?: string; hostname?: string; protocol?: string }> = []
  ): Promise<any> {
    const timestamp = new Date().toISOString();
    const httpsHostnames = Array.from(
      new Set(
        urls
          .filter((item) => item.protocol === 'https' && item.hostname)
          .map((item) => String(item.hostname).toLowerCase())
      )
    ).slice(0, this.MAX_URL_LOOKUPS_PER_ANALYSIS);

    const tlsCertificates = await Promise.all(
      httpsHostnames.map((host) => this.inspectTlsCertificate(host))
    );

    if (!this.vtApiKey) {
      return {
        status: 'UNCONFIGURED',
        notice: 'External threat intelligence providers (VirusTotal) are running in offline/unconfigured mode. Server does not disclose user evidence to third parties without an explicit VIRUSTOTAL_API_KEY.',
        timestamp,
        url_reputation: {
          ...URL_REPUTATION_STATUS,
          results: urls.map((item) => ({
            url: item.url,
            normalized_url: item.normalized_url || item.url,
            provider: 'VirusTotal v3',
            status: 'NOT_CHECKED',
            checked: false,
            verdict: 'UNKNOWN',
            detections: 0,
            total_engines: 0,
            lookup_time: timestamp,
            notice: URL_REPUTATION_STATUS.notice
          }))
        },
        domain_reputation: {
          status: 'NOT_CHECKED',
          checked: false,
          results: []
        },
        tls_certificates: tlsCertificates,
        virustotal: {
          configured: false,
          attachment_results: []
        }
      };
    }

    const attachmentResults: any[] = [];
    for (const att of attachments.slice(0, 3)) {
      if (att.sha256) {
        const res = await this.checkHashVirusTotal(att.sha256);
        attachmentResults.push({ sha256: att.sha256, ...res });
      }
    }

    const uniqueUrls = Array.from(
      new Map(
        urls
          .filter((item) => item.url)
          .map((item) => [item.normalized_url || item.url, item])
      ).values()
    );
    const urlsToCheck = uniqueUrls.slice(0, this.MAX_URL_LOOKUPS_PER_ANALYSIS);
    const checkedUrlResults = await Promise.all(urlsToCheck.map((item) =>
      this.checkUrlVirusTotal(item.url, item.normalized_url || item.url)
    ));
    const uniqueDomains = Array.from(
      new Set(
        urlsToCheck
          .map((item) => item.hostname || '')
          .filter((host) => host && net.isIP(host) === 0)
      )
    ).slice(0, this.MAX_URL_LOOKUPS_PER_ANALYSIS);
    const domainResults = await Promise.all(
      uniqueDomains.map((host) => this.checkDomainVirusTotal(host))
    );

    const skippedUrlResults: UrlReputationLookup[] = uniqueUrls
      .slice(this.MAX_URL_LOOKUPS_PER_ANALYSIS)
      .map((item) => ({
        url: item.url,
        normalized_url: item.normalized_url || item.url,
        provider: 'VirusTotal v3',
        status: 'NOT_CHECKED',
        checked: false,
        verdict: 'UNKNOWN',
        detections: 0,
        total_engines: 0,
        lookup_time: timestamp,
        notice: `Lookup not attempted; the per-message limit of ${this.MAX_URL_LOOKUPS_PER_ANALYSIS} URLs was reached.`
      }));
    const urlResults = [...checkedUrlResults, ...skippedUrlResults];
    const urlLookupStatus = checkedUrlResults.length === 0
      ? 'NOT_CHECKED'
      : checkedUrlResults.every((item) => item.status === 'COMPLETED')
        && skippedUrlResults.length === 0
        ? 'COMPLETED'
        : checkedUrlResults.some((item) => item.status === 'COMPLETED')
          ? 'PARTIAL'
          : 'UNAVAILABLE';

    return {
      status: 'CONFIGURED',
      timestamp,
      url_reputation: {
        status: urlLookupStatus,
        checked: checkedUrlResults.some((item) => item.checked),
        provider: 'VirusTotal v3',
        notice: 'VirusTotal results are external reputation reports; local URL heuristics are separate and do not establish maliciousness.',
        results: urlResults
      },
      domain_reputation: {
        status: domainResults.length === 0 ? 'NOT_CHECKED' : 'COMPLETED',
        checked: domainResults.some((item) => item.checked),
        results: domainResults
      },
      tls_certificates: tlsCertificates,
      virustotal: {
        configured: true,
        attachment_results: attachmentResults
      }
    };
  }
}
