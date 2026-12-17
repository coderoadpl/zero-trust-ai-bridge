import { defineConfig } from 'drizzle-kit';

export default defineConfig({
  schema: './adapters/db/schema.ts',
  out: './drizzle',
  dialect: 'postgresql',
});
