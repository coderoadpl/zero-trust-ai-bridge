ALTER TYPE "audit_action" ADD VALUE 'notification.delivered';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'notification.failed';
--> statement-breakpoint
CREATE TYPE "notification_event" AS ENUM('project.awaiting_approval', 'connection.needs_reconnect', 'project.execution_failed', 'executor.crashed', 'test');
--> statement-breakpoint
CREATE TYPE "notification_delivery_status" AS ENUM('pending', 'delivered', 'failed');
--> statement-breakpoint
CREATE TABLE "notification_deliveries" (
  "id" uuid PRIMARY KEY NOT NULL,
  "event" "notification_event" NOT NULL,
  "dedupe_key" text,
  "payload" jsonb NOT NULL,
  "status" "notification_delivery_status" NOT NULL,
  "attempts" integer NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "next_attempt_at" timestamp with time zone,
  "last_attempt_at" timestamp with time zone,
  "last_http_status" integer,
  "finished_at" timestamp with time zone
);
--> statement-breakpoint
CREATE UNIQUE INDEX "notification_deliveries_dedupe_key_idx" ON "notification_deliveries" ("dedupe_key");
--> statement-breakpoint
CREATE INDEX "notification_deliveries_due_idx" ON "notification_deliveries" ("status", "next_attempt_at");
