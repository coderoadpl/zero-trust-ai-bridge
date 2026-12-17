ALTER TYPE "audit_action" ADD VALUE 'connection.revoked';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'project.rejected';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'project.cancelled';
--> statement-breakpoint
ALTER TYPE "google_call_kind" ADD VALUE 'revoke';
