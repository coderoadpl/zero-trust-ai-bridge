ALTER TYPE "audit_action" ADD VALUE 'owner.initialised';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'owner.token_rotated';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'owner.session_created';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'owner.session_revoked';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'owner.reset';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'owner.auth_failed';
--> statement-breakpoint
CREATE TABLE "owner_tokens" (
  "id" uuid PRIMARY KEY NOT NULL,
  "token_hash" text NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "last_used_at" timestamp with time zone,
  "revoked_at" timestamp with time zone
);
--> statement-breakpoint
CREATE UNIQUE INDEX "owner_tokens_one_active_idx" ON "owner_tokens" ((1)) WHERE "revoked_at" IS NULL;
--> statement-breakpoint
CREATE TABLE "owner_sessions" (
  "id" uuid PRIMARY KEY NOT NULL,
  "session_hash" text NOT NULL,
  "owner_token_id" uuid NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "last_seen_at" timestamp with time zone NOT NULL,
  "idle_expires_at" timestamp with time zone NOT NULL,
  "absolute_expires_at" timestamp with time zone NOT NULL,
  "revoked_at" timestamp with time zone,
  "peer" text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "owner_sessions_session_hash_idx" ON "owner_sessions" ("session_hash");
--> statement-breakpoint
CREATE TABLE "owner_setup_code" (
  "id" integer PRIMARY KEY NOT NULL,
  "code_hash" text NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "consumed_at" timestamp with time zone
);
