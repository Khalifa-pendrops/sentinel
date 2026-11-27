import { logger } from '@sentinel/shared';
import type { GcpConnectorConfig } from './types.js';
import { GcpLoggingClient } from './client.js';
import { buildAuditLogFilter, parseAuditLogs } from './audit-log-listener.js';
import { forwardGcpEventsToIngestion } from './publisher.js';

export interface PollingServiceOptions extends GcpConnectorConfig {
  accessToken?: string | undefined;
  pollIntervalMs?: number | undefined;
  initialLookbackMinutes?: number | undefined;
  services?: string[] | undefined;
  loggingBaseUrl?: string | undefined;
}

const DEFAULT_POLL_INTERVAL_MS = 5000;
const DEFAULT_LOOKBACK_MINUTES = 10;

export class GcpPollingService {
  private readonly config: PollingServiceOptions;
  private readonly client: GcpLoggingClient;
  private cursorTimestamp: Date;
  private running = false;
  private timer: NodeJS.Timeout | undefined;

  constructor(options: PollingServiceOptions) {
    this.config = options;
    this.client = new GcpLoggingClient({
      projectId: options.projectId,
      accessToken: options.accessToken,
      baseUrl: options.loggingBaseUrl,
    });

    const lookback = options.initialLookbackMinutes ?? DEFAULT_LOOKBACK_MINUTES;
    this.cursorTimestamp = new Date(Date.now() - lookback * 60 * 1000);
  }

  getCursor(): Date {
    return this.cursorTimestamp;
  }

  setCursor(date: Date): void {
    this.cursorTimestamp = date;
  }

  async pollOnce(): Promise<{ fetched: number; forwarded: number }> {
    const filter = buildAuditLogFilter({
      since: this.cursorTimestamp,
      services: this.config.services,
    });

    try {
      const { entries } = await this.client.fetchAuditLogs({ filter });
      if (entries.length === 0) {
        return { fetched: 0, forwarded: 0 };
      }

      const events = parseAuditLogs(entries, this.config.projectId);
      const { accepted } = await forwardGcpEventsToIngestion(events, this.config);

      // Only advance cursor when events were successfully accepted by ingestion
      if (accepted > 0) {
        const latestTimestamp = entries[entries.length - 1]?.timestamp;
        if (latestTimestamp !== undefined) {
          const parsedDate = new Date(latestTimestamp);
          if (!Number.isNaN(parsedDate.getTime())) {
            this.cursorTimestamp = new Date(parsedDate.getTime() + 1);
          }
        }
      }

      logger.info('completed GCP audit log poll cycle', {
        projectId: this.config.projectId,
        fetched: entries.length,
        forwarded: accepted,
      });

      return { fetched: entries.length, forwarded: accepted };
    } catch (error: unknown) {
      logger.error('error during GCP audit log polling cycle', {
        projectId: this.config.projectId,
        error: String(error),
      });
      return { fetched: 0, forwarded: 0 };
    }
  }

  async start(): Promise<void> {
    if (this.running) {
      return;
    }

    const health = await this.client.checkPermissionHealth();
    if (!health.ok) {
      logger.warn('GCP connector permission health check warning', { error: health.error });
    } else {
      logger.info('GCP connector permissions verified successfully', { projectId: this.config.projectId });
    }

    this.running = true;
    const interval = this.config.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;

    const tick = async (): Promise<void> => {
      if (!this.running) return;
      await this.pollOnce();
      if (this.running) {
        this.timer = setTimeout(() => {
          void tick();
        }, interval);
      }
    };

    void tick();
  }

  stop(): void {
    this.running = false;
    if (this.timer !== undefined) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
  }
}
