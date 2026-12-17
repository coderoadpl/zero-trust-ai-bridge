ALTER TABLE "projects" ADD COLUMN "bound_execution_mode" "execution_mode";
--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "bound_allow_high_risk_auto" boolean;
--> statement-breakpoint
UPDATE "projects" SET "bound_execution_mode" = "credentials"."execution_mode", "bound_allow_high_risk_auto" = "credentials"."allow_high_risk_auto" FROM "credentials" WHERE "projects"."credential_id" = "credentials"."id" AND "projects"."submitted_at" IS NOT NULL;
