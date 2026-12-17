ALTER TABLE "credentials" ALTER COLUMN "connection_id" DROP NOT NULL;
--> statement-breakpoint
ALTER TABLE "projects" ALTER COLUMN "connection_id" DROP NOT NULL;
