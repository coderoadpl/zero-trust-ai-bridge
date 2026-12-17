ALTER TABLE "google_connections" ADD COLUMN "refresh_token_issued_at" timestamp with time zone;
--> statement-breakpoint
UPDATE "google_connections" SET "refresh_token_issued_at" = "created_at" WHERE "refresh_token_issued_at" IS NULL;
--> statement-breakpoint
ALTER TABLE "google_connections" ALTER COLUMN "refresh_token_issued_at" SET NOT NULL;
