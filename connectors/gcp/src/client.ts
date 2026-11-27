import { execSync } from 'node:child_process';
import { logger } from '@sentinel/shared';
import type { GcpAuditLogEntry } from './types.js';

export interface GcpClientOptions {
  projectId: string;
  accessToken?: string | undefined;
  baseUrl?: string | undefined;
}

export interface FetchEntriesOptions {
  filter: string;
  pageSize?: number | undefined;
  pageToken?: string | undefined;
}

export interface FetchEntriesResult {
  entries: GcpAuditLogEntry[];
  nextPageToken?: string | undefined;
}

const DEFAULT_LOGGING_BASE_URL = 'https://logging.googleapis.com/v2';
const DEFAULT_TIMEOUT_MS = 15000;

function fetchGcloudToken(): string | undefined {
  try {
    const output = execSync('gcloud auth print-access-token', {
      encoding: 'utf8',
      timeout: 10000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const token = output.trim();
    return token.length > 0 ? token : undefined;
  } catch {
    return undefined;
  }
}

export class GcpLoggingClient {
  private readonly projectId: string;
  private accessToken: string | undefined;
  private readonly baseUrl: string;

  constructor(options: GcpClientOptions) {
    this.projectId = options.projectId;
    this.accessToken = options.accessToken ?? process.env['GOOGLE_OAUTH_ACCESS_TOKEN'];
    this.baseUrl = options.baseUrl ?? DEFAULT_LOGGING_BASE_URL;
  }

  async checkPermissionHealth(): Promise<{ ok: boolean; error?: string | undefined }> {
    try {
      const result = await this.fetchAuditLogs({
        filter: 'logName:"cloudaudit.googleapis.com"',
        pageSize: 1,
      });
      void result;
      return { ok: true };
    } catch (err: unknown) {
      return { ok: false, error: String(err) };
    }
  }

  async fetchAuditLogs(options: FetchEntriesOptions): Promise<FetchEntriesResult> {
    let token = this.accessToken ?? process.env['GOOGLE_OAUTH_ACCESS_TOKEN'];
    if (token === undefined || token.trim().length === 0) {
      token = fetchGcloudToken();
      if (token !== undefined) {
        this.accessToken = token;
      }
    }

    if (token === undefined || token.trim().length === 0) {
      throw new Error(
        'GCP authentication token missing: set GOOGLE_OAUTH_ACCESS_TOKEN or pass accessToken to GcpLoggingClient',
      );
    }

    const url = this.baseUrl + '/entries:list';
    const body = {
      resourceNames: ['projects/' + this.projectId],
      filter: options.filter,
      orderBy: 'timestamp asc',
      pageSize: options.pageSize ?? 100,
      ...(options.pageToken !== undefined ? { pageToken: options.pageToken } : {}),
    };

    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer ' + token.trim(),
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
    });

    if (response.status === 401) {
      const refreshedToken = fetchGcloudToken();
      if (refreshedToken !== undefined && refreshedToken !== token) {
        logger.info('refreshed GCP OAuth token via gcloud CLI, retrying request');
        this.accessToken = refreshedToken;

        const retryResponse = await fetch(url, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: 'Bearer ' + refreshedToken.trim(),
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
        });

        if (retryResponse.ok) {
          const retryData = (await retryResponse.json()) as {
            entries?: GcpAuditLogEntry[];
            nextPageToken?: string;
          };
          return {
            entries: retryData.entries ?? [],
            nextPageToken: retryData.nextPageToken,
          };
        }
      }

      logger.error('GCP authentication failed: access token expired or invalid');
      throw new Error('GCP 401 Unauthorized: token expired or invalid');
    }

    if (response.status === 403) {
      const errorText = await response.text();
      logger.error('GCP permission denied: verify roles/logging.viewer on project', { error: errorText });
      throw new Error('GCP 403 Forbidden: caller lacks logging.viewer role on ' + this.projectId);
    }

    if (!response.ok) {
      const errorText = await response.text();
      logger.error('GCP Cloud Logging API request failed', { status: response.status, error: errorText });
      throw new Error('GCP Cloud Logging API error (' + response.status + '): ' + errorText);
    }

    const data = (await response.json()) as {
      entries?: GcpAuditLogEntry[];
      nextPageToken?: string;
    };

    return {
      entries: data.entries ?? [],
      nextPageToken: data.nextPageToken,
    };
  }
}
