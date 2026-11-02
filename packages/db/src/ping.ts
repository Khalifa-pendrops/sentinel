import { prisma } from './client.js';

async function ping(): Promise<void> {
  const result = await prisma.$queryRaw`SELECT 1 as ping`;
  console.log('🎉 Database connection successful:', result);
}

ping()
  .then(() => prisma.$disconnect())
  .catch((err: unknown) => {
    console.error('🚫 Failed to connect to database:', err);
    return prisma.$disconnect().finally(() => process.exit(1));
  });

