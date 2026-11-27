import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { logger } from '@sentinel/shared';
import { GcpPollingService } from './polling-service.js';

// Optionally load .env from workspace or repository root if present
for (const envFile of ['.env', '../../.env']) {
  const fullPath = resolve(process.cwd(), envFile);
  if (existsSync(fullPath)) {
    try {
      process.loadEnvFile(fullPath);
    } catch {
      // Ignored if file cannot be read or parsed
    }
  }
}

const projectId = process.env['GCP_PROJECT_ID'] ?? 'testbox-3cc16';
const ingestionUrl = process.env['SENTINEL_INGESTION_URL'] ?? 'http://localhost:8080';
const apiKey = process.env['SENTINEL_API_KEY'];
const accessToken = process.env['GOOGLE_OAUTH_ACCESS_TOKEN'];
const isOnce = process.argv.includes('--once');
const lookbackMinutes = process.env['GCP_LOOKBACK_MINUTES']
  ? Number(process.env['GCP_LOOKBACK_MINUTES'])
  : undefined;

logger.info('initializing Sentinel GCP Cloud Connector', {
  projectId,
  ingestionUrl,
  hasApiKey: apiKey !== undefined,
  hasAccessToken: accessToken !== undefined,
  lookbackMinutes: lookbackMinutes ?? 10,
  mode: isOnce ? 'single-poll' : 'continuous',
});

const service = new GcpPollingService({
  projectId,
  ingestionUrl,
  ...(apiKey !== undefined ? { apiKey } : {}),
  ...(accessToken !== undefined ? { accessToken } : {}),
  ...(lookbackMinutes !== undefined ? { initialLookbackMinutes: lookbackMinutes } : {}),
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
