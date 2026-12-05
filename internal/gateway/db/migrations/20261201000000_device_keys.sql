-- Device keys: a P-256 key made in a phone's secure hardware (Secure Enclave, StrongBox), unlocked by the phone's
-- biometrics, that signs a statement of the exact action it approves. A device key isn't an MFA method: it can't sign
-- in, step up or verify anything outside its allowed_actions, and it doesn't count toward users.mfa_enrolled.
--
-- The phone enrolls a key from its own session, right after signing in: that sign-in verified one of the person's MFA
-- factors in the browser, and enrolling needs a step-up that recent.
CREATE TABLE IF NOT EXISTS device_keys (
  id BIGSERIAL PRIMARY KEY,
  public_id TEXT NOT NULL UNIQUE,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label VARCHAR(150) NOT NULL,
  platform VARCHAR(20) NOT NULL CHECK (platform IN ('ios', 'android')),
  public_key BYTEA NOT NULL,
  allowed_actions TEXT[] NOT NULL,
  created_by_session_id BIGINT REFERENCES user_sessions(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_device_keys_user ON device_keys(user_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_device_keys_public_key ON device_keys(public_key);

-- A device key challenge is one statement for the key to sign, bound to the key, the action and its target. It is
-- single-use and short-lived. statement holds the exact bytes the phone signs; verification also rebuilds them from
-- the target as it is then, so a target that changed after the phone showed it is refused.
CREATE TABLE IF NOT EXISTS device_key_challenges (
  id TEXT PRIMARY KEY,
  device_key_id BIGINT NOT NULL REFERENCES device_keys(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  statement BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_key_challenges_expires ON device_key_challenges(expires_at);

-- Device key signatures are rate limited like MFA factors, as attempt method type 3.
ALTER TABLE mfa_attempts DROP CONSTRAINT IF EXISTS mfa_attempts_method_type_check;
ALTER TABLE mfa_attempts ADD CONSTRAINT mfa_attempts_method_type_check CHECK (method_type IN (1, 2, 3));
