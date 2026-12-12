-- Consecutive k8sgpt reports an alert was absent from. Two in a row resolves it quietly (repo.upsert_report).
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS missed int NOT NULL DEFAULT 0;
