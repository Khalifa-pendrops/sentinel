import { PubSub } from '@google-cloud/pubsub';
import type { SentinelEvent } from '@sentinel/event-schema';
import { logger } from '@sentinel/shared';

const pubsub = new PubSub({ projectId: process.env['GCP_PROJECT_ID'] ?? 'sentinel-dev' });
const topicName = process.env['PUBSUB_TOPIC'] ?? 'sentinel-events-dev';

export async function publishEvent(event: SentinelEvent): Promise<void> {
  const dataBuffer = Buffer.from(JSON.stringify(event));
  const topic = pubsub.topic(topicName);

  try {
    const messageId = await topic.publishMessage({ data: dataBuffer });
    logger.info('event published to queue', { eventId: event.id, messageId });
  } catch (err: unknown) {
    const isNotFound = err instanceof Error && err.message.includes('NOT_FOUND');
    if (isNotFound) {
      logger.info('topic not found in PubSub, creating topic automatically', { topicName });
      const [createdTopic] = await topic.get({ autoCreate: true });
      const messageId = await createdTopic.publishMessage({ data: dataBuffer });
      logger.info('event published to queue after auto-creation', { eventId: event.id, messageId });
      return;
    }
    throw err;
  }
}
