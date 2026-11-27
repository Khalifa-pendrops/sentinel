import { logger } from '@sentinel/shared';
import { GcpPollingService } from './polling-service.js';

const projectId = process.env['GCP_PROJECT_ID'] ?? 'testbox-3cc16';
const ingestionUrl = process.env['SENTINEL_INGESTION_URL'] ?? 'http://localhost:8080';
const apiKey = process.env['SENTINEL_API_KEY'];
const accessToken = process.env['GOOGLE_OAUTH_ACCESS_TOKEN'];
const isOnce = process.argv.includes('--once');

logger.info('initializing Sentinel GCP Cloud Connector', {
  projectId,
  ingestionUrl,
  hasApiKey: apiKey !== undefined,
  hasAccessToken: accessToken !== undefined,
  mode: isOnce ? 'single-poll' : 'continuous',
});

const service = new GcpPollingService({
  projectId,
  ingestionUrl,
  ...(apiKey !== undefined ? { apiKey } : {}),
  ...(accessToken !== undefined ? { accessToken } : {}),
});

if (isOnce) {
  service
    .pollOnce()
    .then((result) => {
      logger.info('single poll completed', result);
      process.exit(0);
    })
    .catch((err: unknown) => {
      logger.error('single poll failed', { error: String(err) });
      process.exit(1);
    });
} else {
  void service.start();
  logger.info('Sentinel GCP Cloud Connector is running. Press Ctrl+C to terminate.');

  const shutdown = (): void => {
    logger.info('stopping GCP connector...');
    service.stop();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
