-- More alert channels. The outbox still stores what happened, never a URL, key or password.
ALTER TABLE notifications DROP CONSTRAINT IF EXISTS notifications_channel_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('mattermost','keep','slack','webhook','pagerduty','email'));
