ALTER TABLE `alert_channels` ADD `isDefault` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `alert_rules` ADD `useDefaultChannels` integer DEFAULT false NOT NULL;--> statement-breakpoint
UPDATE `alert_rules` SET `useDefaultChannels` = 1 WHERE `builtIn` IS NOT NULL AND `channelIds` = '[]';--> statement-breakpoint
CREATE INDEX `alert_events_rule_subject_id_idx` ON `alert_events` (`ruleId`,`subjectKey`,`id`);
