-- The phone app signs in through the same Google redirect as the CLI, so deployments register no new redirect URI.
-- client says which kind of login it is: a mobile login has no browser step (no binding cookie, no browser MFA), and
-- its login code only makes a mobile session, as a CLI login's code only makes a CLI session.
ALTER TABLE cli_login_states
  ADD COLUMN IF NOT EXISTS client VARCHAR(10) NOT NULL DEFAULT 'cli' CHECK (client IN ('cli', 'mobile'));
