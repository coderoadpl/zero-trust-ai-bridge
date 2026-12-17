ALTER TABLE "google_connections" ADD COLUMN "providers" jsonb DEFAULT '["gmail"]'::jsonb NOT NULL;
