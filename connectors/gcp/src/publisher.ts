import { logger } from '@sentinel/shared';
import type { ClientEvent } from '@sentinel/event-schema';
import type { GcpConnectorConfig } from './types.js';

const DEFAULT_INGESTION_URL = 'http://localhost:8080';
const DEFAULT_REQUEST_TIMEOUT_MS = 10000;

export async function forwardGcpEventsToIngestion(
  events: ClientEvent[],
  config: GcpConnectorConfig,
): Promise<{ accepted: number; failed: number }> {
  if (events.length === 0) {
    return { accepted: 0, failed: 0 };
  }

  const ingestionUrl = config.ingestionUrl ?? DEFAULT_INGESTION_URL;
  const apiKey = config.apiKey;

  if (apiKey === undefined || apiKey.length === 0) {
    logger.warn('GCP connector missing API key - cannot forward events to ingestion');
    return { accepted: 0, failed: events.length };
  }

  try {
    const response = await fetch(ingestionUrl + '/v1/events', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-sentinel-api-key': apiKey,
      },
      body: JSON.stringify(events),
      signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
    });

    if (response.status >= 200 && response.status < 300) {
      logger.info('forwarded GCP audit events to ingestion', { count: events.length });
      return { accepted: events.length, failed: 0 };
    }

    const errorBody = await response.text();
    logger.error('ingestion rejected GCP audit events', { status: response.status, error: errorBody });
    return { accepted: 0, failed: events.length };
  } catch (error: unknown) {
    logger.error('failed to forward GCP audit events to ingestion', { error: String(error) });
    return { accepted: 0, failed: events.length };
  }
}
