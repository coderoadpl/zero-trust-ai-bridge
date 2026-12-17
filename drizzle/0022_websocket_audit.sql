ALTER TYPE "public"."audit_action" ADD VALUE IF NOT EXISTS 'websocket.opened';--> statement-breakpoint
ALTER TYPE "public"."audit_action" ADD VALUE IF NOT EXISTS 'websocket.closed';
