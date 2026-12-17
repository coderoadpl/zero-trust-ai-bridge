ALTER TYPE "audit_action" ADD VALUE 'secret.release_mode_changed';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.profile_created';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.profile_changed';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.profile_deleted';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.grant_added';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.grant_removed';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.lease_opened';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.lease_ended';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.requested';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.approved';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.rejected';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.cancelled';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.expired';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.refused';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.collected';
--> statement-breakpoint
ALTER TYPE "audit_action" ADD VALUE 'release.reported';
--> statement-breakpoint
CREATE TYPE "secret_release_mode" AS ENUM('off', 'approval', 'lease');
--> statement-breakpoint
ALTER TABLE "secrets" ADD COLUMN "release_mode" "secret_release_mode" DEFAULT 'off' NOT NULL;
--> statement-breakpoint
CREATE TYPE "release_grant_mode" AS ENUM('approval', 'lease');
--> statement-breakpoint
CREATE TYPE "release_status" AS ENUM('pending', 'approved', 'collected', 'rejected', 'cancelled', 'expired', 'refused', 'collect_expired');
--> statement-breakpoint
CREATE TYPE "release_decided_by" AS ENUM('owner', 'lease');
--> statement-breakpoint
CREATE TABLE "release_profiles" (
  "id" uuid PRIMARY KEY NOT NULL,
  "name" varchar(63) NOT NULL,
  "description" text NOT NULL,
  "secret_id" uuid NOT NULL,
  "target" jsonb NOT NULL,
  "command" jsonb,
  "argv_acknowledged" boolean NOT NULL,
  "config_version" integer NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "updated_at" timestamp with time zone NOT NULL,
  "deleted_at" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "release_profiles" ADD CONSTRAINT "release_profiles_secret_id_secrets_id_fk" FOREIGN KEY ("secret_id") REFERENCES "public"."secrets"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
CREATE UNIQUE INDEX "release_profiles_name_idx" ON "release_profiles" ("name");
--> statement-breakpoint
CREATE INDEX "release_profiles_secret_id_idx" ON "release_profiles" ("secret_id");
--> statement-breakpoint
CREATE TABLE "release_grants" (
  "profile_id" uuid NOT NULL,
  "credential_id" uuid NOT NULL,
  "mode" "release_grant_mode" NOT NULL,
  "lease_seconds" integer,
  "releases_per_day" integer NOT NULL,
  "lease_until" timestamp with time zone,
  "lease_config_version" integer,
  "created_at" timestamp with time zone NOT NULL,
  "removed_at" timestamp with time zone,
  CONSTRAINT "release_grants_profile_id_credential_id_pk" PRIMARY KEY("profile_id", "credential_id")
);
--> statement-breakpoint
ALTER TABLE "release_grants" ADD CONSTRAINT "release_grants_profile_id_release_profiles_id_fk" FOREIGN KEY ("profile_id") REFERENCES "public"."release_profiles"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "release_grants" ADD CONSTRAINT "release_grants_credential_id_credentials_id_fk" FOREIGN KEY ("credential_id") REFERENCES "public"."credentials"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
CREATE INDEX "release_grants_credential_id_idx" ON "release_grants" ("credential_id");
--> statement-breakpoint
CREATE TABLE "secret_releases" (
  "id" uuid PRIMARY KEY NOT NULL,
  "credential_id" uuid NOT NULL,
  "profile_id" uuid NOT NULL,
  "secret_id" uuid NOT NULL,
  "profile_config_version" integer NOT NULL,
  "status" "release_status" NOT NULL,
  "client_ref" varchar(64),
  "claim" jsonb,
  "peer" text NOT NULL,
  "binding_hash" text NOT NULL,
  "decided_by" "release_decided_by",
  "opened_lease" boolean NOT NULL,
  "created_at" timestamp with time zone NOT NULL,
  "decided_at" timestamp with time zone,
  "collectable_until" timestamp with time zone,
  "collected_at" timestamp with time zone,
  "expires_at" timestamp with time zone,
  "secret_version" integer,
  "refusal" jsonb,
  "report" jsonb
);
--> statement-breakpoint
ALTER TABLE "secret_releases" ADD CONSTRAINT "secret_releases_credential_id_credentials_id_fk" FOREIGN KEY ("credential_id") REFERENCES "public"."credentials"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "secret_releases" ADD CONSTRAINT "secret_releases_profile_id_release_profiles_id_fk" FOREIGN KEY ("profile_id") REFERENCES "public"."release_profiles"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "secret_releases" ADD CONSTRAINT "secret_releases_secret_id_secrets_id_fk" FOREIGN KEY ("secret_id") REFERENCES "public"."secrets"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
CREATE UNIQUE INDEX "secret_releases_credential_id_client_ref_idx" ON "secret_releases" ("credential_id", "client_ref");
--> statement-breakpoint
CREATE INDEX "secret_releases_status_idx" ON "secret_releases" ("status");
--> statement-breakpoint
CREATE INDEX "secret_releases_profile_id_idx" ON "secret_releases" ("profile_id");
