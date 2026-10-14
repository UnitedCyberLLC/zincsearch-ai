-- The person behind a proposal, independent of how they authenticated (session, token, basic).
-- Separation of duties compares this, not the actor string. NULL for proposals made by the agent.
ALTER TABLE approvals ADD COLUMN created_by_user text;
