ALTER TABLE "release_grants" ADD COLUMN "lease_opened_at" timestamp with time zone;
--> statement-breakpoint
UPDATE "release_grants" SET "lease_opened_at" = "lease_until" - "lease_seconds" * interval '1 second' WHERE "lease_until" IS NOT NULL;
