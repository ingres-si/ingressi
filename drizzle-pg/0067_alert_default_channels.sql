ALTER TABLE "alert_channels" ADD COLUMN "isDefault" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "alert_rules" ADD COLUMN "useDefaultChannels" boolean DEFAULT false NOT NULL;--> statement-breakpoint
UPDATE "alert_rules" SET "useDefaultChannels" = true WHERE "builtIn" IS NOT NULL AND "channelIds" = '[]';--> statement-breakpoint
CREATE INDEX "alert_events_rule_subject_id_idx" ON "alert_events" USING btree ("ruleId","subjectKey","id");