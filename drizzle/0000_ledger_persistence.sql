CREATE TYPE "public"."approval_decision" AS ENUM('approve', 'reject');--> statement-breakpoint
CREATE TYPE "public"."audit_action" AS ENUM('credential.issued', 'credential.revoked', 'connection.created', 'connection.reconnected', 'project.created', 'project.submitted', 'operation.proposed', 'approval.granted', 'approval.rejected', 'operation.executing', 'operation.executed', 'operation.failed', 'operation.interrupted', 'undo.requested', 'operation.undone', 'google.call', 'read.served');--> statement-breakpoint
CREATE TYPE "public"."execution_mode" AS ENUM('auto', 'approval');--> statement-breakpoint
CREATE TYPE "public"."google_call_kind" AS ENUM('execute', 'capture', 'preview', 'undo', 'refresh', 'probe');--> statement-breakpoint
CREATE TYPE "public"."google_connection_status" AS ENUM('active', 'needs_reconnect', 'revoked');--> statement-breakpoint
CREATE TYPE "public"."operation_kind" AS ENUM('read', 'write', 'undo');--> statement-breakpoint
CREATE TYPE "public"."operation_status" AS ENUM('proposed', 'approved', 'rejected', 'executing', 'executed', 'failed', 'undoing', 'undone', 'undo_failed', 'cancelled', 'expired');--> statement-breakpoint
CREATE TYPE "public"."project_status" AS ENUM('draft', 'submitted', 'approved', 'partially_approved', 'rejected', 'executing', 'executed', 'partially_failed', 'failed', 'undone', 'partially_undone', 'cancelled', 'expired');--> statement-breakpoint
CREATE TABLE "approvals" (
	"id" uuid PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"operation_record_id" uuid NOT NULL,
	"decision" "approval_decision" NOT NULL,
	"bound_credential_id" uuid NOT NULL,
	"bound_operation_id" text NOT NULL,
	"bound_input_hash" text NOT NULL,
	"bound_resource_ids" jsonb NOT NULL,
	"bound_constraints_hash" text NOT NULL,
	"bound_registry_version" text NOT NULL,
	"bound_pre_state_hash" text,
	"nonce" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	"decided_at" timestamp with time zone NOT NULL
);--> statement-breakpoint
CREATE TABLE "audit_events" (
	"id" uuid PRIMARY KEY NOT NULL,
	"seq" bigserial NOT NULL,
	"at" timestamp with time zone NOT NULL,
	"actor" jsonb NOT NULL,
	"action" "audit_action" NOT NULL,
	"subject" jsonb NOT NULL,
	"call_kind" "google_call_kind",
	"payload" jsonb NOT NULL,
	"payload_hash" text NOT NULL,
	"prev_hash" text NOT NULL,
	"hash" text NOT NULL
);--> statement-breakpoint
CREATE TABLE "credentials" (
	"id" uuid PRIMARY KEY NOT NULL,
	"name" varchar(64) NOT NULL,
	"connection_id" uuid NOT NULL,
	"secret_hash" text NOT NULL,
	"execution_mode" "execution_mode" NOT NULL,
	"grants" jsonb NOT NULL,
	"expires_at" timestamp with time zone,
	"rate_limit" jsonb NOT NULL,
	"allow_high_risk_auto" boolean NOT NULL,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone NOT NULL,
	"last_used_at" timestamp with time zone NOT NULL
);--> statement-breakpoint
CREATE TABLE "google_connections" (
	"id" uuid PRIMARY KEY NOT NULL,
	"label" varchar(64) NOT NULL,
	"account_email" text NOT NULL,
	"granted_scopes" jsonb NOT NULL,
	"refresh_token_cipher" jsonb NOT NULL,
	"access_token_cipher" jsonb,
	"access_token_expires_at" timestamp with time zone,
	"status" "google_connection_status" NOT NULL,
	"created_at" timestamp with time zone NOT NULL,
	"last_refreshed_at" timestamp with time zone NOT NULL,
	"last_used_at" timestamp with time zone NOT NULL
);--> statement-breakpoint
CREATE TABLE "operation_records" (
	"id" uuid PRIMARY KEY NOT NULL,
	"project_id" uuid,
	"sequence" integer,
	"operation_id" text NOT NULL,
	"kind" "operation_kind" NOT NULL,
	"client_ref" varchar(64),
	"input" jsonb NOT NULL,
	"input_hash" text NOT NULL,
	"status" "operation_status" NOT NULL,
	"pre_state" jsonb,
	"pre_state_hash" text,
	"pre_state_purged_at" timestamp with time zone,
	"preview" jsonb,
	"previewed_at" timestamp with time zone,
	"result" jsonb,
	"error" jsonb,
	"attempts" integer NOT NULL,
	"undoes_operation_id" uuid,
	"undone_by_operation_id" uuid,
	"proposed_at" timestamp with time zone,
	"decided_at" timestamp with time zone,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone
);--> statement-breakpoint
CREATE TABLE "projects" (
	"id" uuid PRIMARY KEY NOT NULL,
	"name" varchar(120) NOT NULL,
	"credential_id" uuid NOT NULL,
	"connection_id" uuid NOT NULL,
	"status" "project_status" NOT NULL,
	"note" text,
	"created_at" timestamp with time zone,
	"submitted_at" timestamp with time zone,
	"decided_at" timestamp with time zone,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone,
	"expires_at" timestamp with time zone,
	"project_hash" text,
	"previewed_at" timestamp with time zone
);--> statement-breakpoint
CREATE INDEX "audit_events_seq_idx" ON "audit_events" USING btree ("seq");--> statement-breakpoint
CREATE INDEX "operation_records_project_id_sequence_idx" ON "operation_records" USING btree ("project_id","sequence");--> statement-breakpoint
CREATE INDEX "projects_status_idx" ON "projects" USING btree ("status");
