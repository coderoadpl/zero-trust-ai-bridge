ALTER TYPE "audit_action" ADD VALUE 'secret.pool_created';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'secret.pool_deleted';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'secret.created';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'secret.config_changed';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'secret.rotated';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'secret.rolled_back';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'secret.revoked';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'secret.version_destroyed';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'http.call';
--> statement-breakpoint
CREATE TYPE "secret_approval_policy" AS ENUM('batch', 'auto');
--> statement-breakpoint
CREATE TABLE "secret_pools" (
  "id" uuid PRIMARY KEY NOT NULL,
  "name" varchar(63) NOT NULL,
  "description" text NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "updated_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "secret_pools_name_idx" ON "secret_pools" ("name");
--> statement-breakpoint
CREATE TABLE "secrets" (
  "id" uuid PRIMARY KEY NOT NULL,
  "pool_id" uuid NOT NULL,
  "name" varchar(63) NOT NULL,
  "description" text NOT NULL,
  "placement" jsonb NOT NULL,
  "hosts" jsonb NOT NULL,
  "extra_request_headers" jsonb NOT NULL,
  "approval_policy" "secret_approval_policy" NOT NULL,
  "rate_limit" jsonb NOT NULL,
  "grace_seconds" integer NOT NULL,
  "config_version" integer NOT NULL,
  "current_version" integer NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "updated_at" timestamp with time zone NOT NULL,
  "last_used_at" timestamp with time zone,
  "revoked_at" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "secrets" ADD CONSTRAINT "secrets_pool_id_secret_pools_id_fk" FOREIGN KEY ("pool_id") REFERENCES "public"."secret_pools"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
CREATE UNIQUE INDEX "secrets_pool_id_name_idx" ON "secrets" ("pool_id", "name");
--> statement-breakpoint
CREATE TABLE "secret_versions" (
  "secret_id" uuid NOT NULL,
  "version" integer NOT NULL,
  "value_cipher" jsonb,
  "value_length" integer NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "superseded_at" timestamp with time zone,
  "usable_until" timestamp with time zone,
  "destroyed_at" timestamp with time zone,
  CONSTRAINT "secret_versions_secret_id_version_pk" PRIMARY KEY("secret_id", "version")
);
--> statement-breakpoint
ALTER TABLE "secret_versions" ADD CONSTRAINT "secret_versions_secret_id_secrets_id_fk" FOREIGN KEY ("secret_id") REFERENCES "public"."secrets"("id") ON DELETE no action ON UPDATE no action;
