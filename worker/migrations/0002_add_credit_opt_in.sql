-- Add optional public contributor credit opt-in preference (0 = private/not credited, 1 = opt-in to handle credit).

ALTER TABLE submissions ADD COLUMN credit_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (credit_opt_in IN (0, 1));
