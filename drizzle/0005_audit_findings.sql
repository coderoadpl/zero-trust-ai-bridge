ALTER TABLE "operation_records" ADD COLUMN "bound_registry_version" text;--> statement-breakpoint
ALTER TABLE "audit_events" ALTER COLUMN "payload" DROP NOT NULL;
