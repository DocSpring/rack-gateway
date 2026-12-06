import { randomBytes } from 'node:crypto'
import { Client } from 'pg'
import { decryptMfaSecret, encryptMfaSecret } from './column-crypto'

function getFallbackDatabaseUrl(): string {
  const e2eUrl = process.env.E2E_DATABASE_URL

  if (e2eUrl && e2eUrl !== 'undefined' && e2eUrl.trim().length > 0) {
    return e2eUrl.trim()
  }

  const port = process.env.POSTGRES_PORT || '55432'
  return `postgres://postgres:postgres@127.0.0.1:${port}/gateway_test?sslmode=disable`
}

const parseDatabaseUrlList = (value?: string) =>
  value
    ? value
        .split(',')
        .map((entry) => entry.trim())
        .filter((entry) => entry.length > 0)
    : []

export function listE2eDatabaseUrls(): string[] {
  const urls = new Set<string>()
  for (const value of parseDatabaseUrlList(process.env.E2E_DATABASE_URLS)) {
    urls.add(value)
  }

  // Only use E2E-specific database URLs, not the dev database
  const fallbacks = [
    process.env.E2E_DATABASE_URL,
    process.env.TEST_DATABASE_URL,
    process.env.RGW_DATABASE_URL,
    process.env.GATEWAY_DATABASE_URL,
    getFallbackDatabaseUrl(),
  ]

  for (const fallback of fallbacks) {
    if (fallback && fallback.trim().length > 0 && fallback !== 'undefined') {
      urls.add(fallback.trim())
    }
  }

  // Filter out dev database and "undefined" string - only return test databases
  return Array.from(urls).filter((url) => !url.includes('/gateway_dev') && url !== 'undefined')
}

function resolveConnectionString() {
  const candidates = [
    process.env.E2E_DATABASE_URL,
    process.env.TEST_DATABASE_URL,
    process.env.RGW_DATABASE_URL,
    process.env.GATEWAY_DATABASE_URL,
    process.env.DATABASE_URL,
  ]
    .map((value) => value?.trim())
    .filter((value): value is string => Boolean(value && value.length > 0 && value !== 'undefined'))

  const defaultPlaceholder = /postgres:\/\/[^@]*@?localhost:5432\/postgres(?:\?|$)/iu

  if (candidates.length === 0) {
    return getFallbackDatabaseUrl()
  }

  const [selected] = candidates
  if (defaultPlaceholder.test(selected)) {
    return getFallbackDatabaseUrl()
  }

  return selected
}

function resolveSslConfig() {
  const sslMode = (process.env.DATABASE_SSL || '').toLowerCase()
  if (sslMode === 'disable' || sslMode === 'false') {
    return
  }
  return { rejectUnauthorized: false }
}

async function withDbClient<T>(handler: (client: Client) => Promise<T>): Promise<T> {
  const connectionString = resolveConnectionString()

  const client = new Client({
    connectionString,
    ssl: resolveSslConfig(),
  })

  try {
    await client.connect()
    return await handler(client)
  } finally {
    // Ignore errors when closing the connection - we're already cleaning up
    await client.end().catch(() => {
      // Intentionally empty
    })
  }
}

export async function cleanupE2eArtifacts() {
  await withDbClient(async (client) => {
    const { rows } = await client.query<{ fn: string | null }>(
      `SELECT to_regprocedure('audit.reset_for_tests()') AS fn`
    )
    const resetFnExists = Boolean(rows[0]?.fn)

    if (resetFnExists) {
      await client.query("SET audit.allow_reset = 'on';")
      try {
        await client.query('SELECT audit.reset_for_tests();')
      } finally {
        await client.query('RESET audit.allow_reset;')
      }
    } else {
      await client.query("SET session_replication_role = 'replica';")
      try {
        await client.query('TRUNCATE TABLE audit.audit_event_aggregated RESTART IDENTITY CASCADE;')
        await client.query('TRUNCATE TABLE audit.audit_event CASCADE;')
      } finally {
        await client.query("SET session_replication_role = 'origin';")
      }
    }
    await client.query("DELETE FROM api_tokens WHERE name LIKE 'E2E Web%';")
    await client.query("DELETE FROM users WHERE name LIKE 'E2E Web%';")
  })
}

export async function ensureAdminUser(): Promise<void> {
  await withDbClient(async (client) => {
    await client.query(
      `
        INSERT INTO users (email, name, roles)
        VALUES ($1, $2, $3)
        ON CONFLICT (email) DO UPDATE
        SET name = EXCLUDED.name,
            roles = EXCLUDED.roles,
            updated_at = NOW()
      `,
      ['admin@example.com', 'Admin User', '["admin"]']
    )
  })
}

export interface AggregatedAuditSeed {
  firstEventId: number
  lastEventId: number
  eventCount: number
  userEmail: string
  userName: string
  actionType: string
  action: string
  command: string
  resource: string
  resourceType: string
  status: string
  rbacDecision: string
  httpStatus: number
  minResponseTimeMs: number
  maxResponseTimeMs: number
  avgResponseTimeMs: number
  ipAddress: string
  userAgent: string
  details: string
  // When the entry was seen (first and last): now unless given
  seenAt: Date
}

export async function seedAggregatedAuditLog(
  overrides: Partial<AggregatedAuditSeed> = {}
): Promise<void> {
  const defaults: AggregatedAuditSeed = {
    firstEventId: 1,
    lastEventId: 3,
    eventCount: 3,
    userEmail: 'admin@example.com',
    userName: 'Admin User',
    actionType: 'convox',
    action: 'app.list',
    command: '',
    resource: 'all',
    resourceType: 'app',
    status: 'success',
    rbacDecision: 'allow',
    httpStatus: 200,
    minResponseTimeMs: 8,
    maxResponseTimeMs: 12,
    avgResponseTimeMs: 10,
    ipAddress: '172.217.167.113',
    userAgent: 'Playwright CLI',
    details: '{}',
    seenAt: new Date(),
  }

  const seed: AggregatedAuditSeed = { ...defaults, ...overrides }
  const firstHash = randomBytes(32)
  const lastHash = randomBytes(32)

  await withDbClient(async (client) => {
    await client.query(
      `
        INSERT INTO audit.audit_event_aggregated (
          first_event_id,
          last_event_id,
          first_seen,
          last_seen,
          first_hash,
          last_hash,
          event_count,
          min_response_time_ms,
          max_response_time_ms,
          avg_response_time_ms,
          user_email,
          user_name,
          api_token_id,
          api_token_name,
          action_type,
          action,
          command,
          resource,
          resource_type,
          details,
          ip_address,
          user_agent,
          status,
          rbac_decision,
          http_status,
          deploy_approval_request_id
        )
        VALUES (
          $1,
          $2,
          $3,
          $4,
          $5,
          $6,
          $7,
          $8,
          $9,
          $10,
          $11,
          $12,
          NULL,
          NULL,
          $13,
          $14,
          $15,
          $16,
          $17,
          $18,
          $19,
          $20,
          $21,
          $22,
          $23,
          NULL
        )
      `,
      [
        seed.firstEventId,
        seed.lastEventId,
        seed.seenAt,
        seed.seenAt,
        firstHash,
        lastHash,
        seed.eventCount,
        seed.minResponseTimeMs,
        seed.maxResponseTimeMs,
        seed.avgResponseTimeMs,
        seed.userEmail,
        seed.userName,
        seed.actionType,
        seed.action,
        seed.command,
        seed.resource,
        seed.resourceType,
        seed.details,
        seed.ipAddress,
        seed.userAgent,
        seed.status,
        seed.rbacDecision,
        seed.httpStatus,
      ]
    )
  })
}

export async function resetAllMfaState() {
  await withDbClient(async (client) => {
    await client.query('TRUNCATE TABLE trusted_devices RESTART IDENTITY CASCADE;')
    await client.query('TRUNCATE TABLE mfa_backup_codes RESTART IDENTITY CASCADE;')
    await client.query('TRUNCATE TABLE mfa_methods RESTART IDENTITY CASCADE;')
    await client.query(
      `UPDATE user_sessions
          SET trusted_device_id = NULL,
              mfa_verified_at = NULL,
              recent_step_up_at = NULL;`
    )
    await client.query(
      'UPDATE users SET mfa_enrolled = FALSE, mfa_enforced_at = NULL, preferred_mfa_method = NULL;'
    )
    // Delete any MFA-related global settings (app_name = NULL)
    await client.query(
      `DELETE FROM settings
        WHERE app_name IS NULL
          AND key IN ('mfa_require_all_users', 'mfa_trusted_device_ttl_days', 'mfa_step_up_window_minutes');`
    )
  })
}

export async function expireStepUpForAllSessions() {
  await withDbClient(async (client) => {
    await client.query(
      `UPDATE user_sessions
          SET recent_step_up_at = NULL,
              mfa_verified_at = COALESCE(mfa_verified_at, NOW())
        WHERE recent_step_up_at IS NOT NULL OR mfa_verified_at IS NULL;`
    )
  })
}

export async function resetMfaForUser(email: string) {
  await withDbClient(async (client) => {
    await client.query(
      'DELETE FROM mfa_methods WHERE user_id = (SELECT id FROM users WHERE email = $1);',
      [email]
    )
    await client.query(
      'DELETE FROM mfa_backup_codes WHERE user_id = (SELECT id FROM users WHERE email = $1);',
      [email]
    )
    await client.query(
      'DELETE FROM trusted_devices WHERE user_id = (SELECT id FROM users WHERE email = $1);',
      [email]
    )
    await client.query(
      'UPDATE users SET mfa_enrolled = FALSE, mfa_enforced_at = NULL, preferred_mfa_method = NULL WHERE email = $1;',
      [email]
    )
    await client.query(
      'UPDATE user_sessions SET trusted_device_id = NULL, mfa_verified_at = NULL, recent_step_up_at = NULL WHERE user_id = (SELECT id FROM users WHERE email = $1);',
      [email]
    )
  })
}

export async function enforceMfaForUser(email: string) {
  await withDbClient(async (client) => {
    await client.query('UPDATE users SET mfa_enforced_at = NOW() WHERE email = $1;', [email])
  })
}

export async function clearMfaAttempts() {
  await withDbClient(async (client) => {
    await client.query('TRUNCATE TABLE mfa_attempts RESTART IDENTITY CASCADE;')
    await client.query('TRUNCATE TABLE used_totp_steps RESTART IDENTITY CASCADE;')
  })
}

interface StoredMfaSecret {
  user_id: string
  secret: string | null
}

// TOTP seeds are stored encrypted and bound to the user (see column-crypto.ts).
function decryptStoredSecret(row?: StoredMfaSecret): string | null {
  if (!row?.secret) {
    return null
  }
  return decryptMfaSecret(row.user_id, row.secret)
}

export async function getUserMfaSecret(email: string): Promise<string | null> {
  return await withDbClient(async (client) => {
    const result = await client.query<StoredMfaSecret>(
      `SELECT user_id, secret FROM mfa_methods
       WHERE user_id = (SELECT id FROM users WHERE email = $1)
       AND type = 'totp'
       AND confirmed_at IS NOT NULL
       ORDER BY created_at DESC
       LIMIT 1;`,
      [email]
    )
    return decryptStoredSecret(result.rows[0])
  })
}

// latestAuditEventId is the ID of the newest audit event (what a Slack message's link names), or null.
export async function latestAuditEventId(): Promise<number | null> {
  return await withDbClient(async (client) => {
    const result = await client.query<{ id: string }>(
      'SELECT id FROM audit.audit_event ORDER BY id DESC LIMIT 1;'
    )
    const id = result.rows[0]?.id
    return id ? Number(id) : null
  })
}

export async function getPendingTotpSecret(email: string): Promise<string | null> {
  return await withDbClient(async (client) => {
    const result = await client.query<StoredMfaSecret>(
      `SELECT user_id, secret FROM mfa_methods
       WHERE user_id = (SELECT id FROM users WHERE email = $1)
         AND type = 'totp'
         AND confirmed_at IS NULL
       ORDER BY created_at DESC
       LIMIT 1;`,
      [email]
    )
    return decryptStoredSecret(result.rows[0])
  })
}

export async function clearAllGlobalSettings() {
  await withDbClient(async (client) => {
    // Clear all global settings except the ones needed for E2E tests
    await client.query(
      `DELETE FROM settings
       WHERE app_name IS NULL
       AND key NOT IN ('mfa', 'service_image_patterns')`
    )
  })
}

export async function getUserMfaEnrolled(email: string): Promise<boolean> {
  return await withDbClient(async (client) => {
    const result = await client.query('SELECT mfa_enrolled FROM users WHERE email = $1;', [email])
    return result.rows[0]?.mfa_enrolled ?? false
  })
}

// Whether the user prefers a security key and has one, so the MFA challenge page starts it by itself.
export async function getUserPrefersWebAuthn(email: string): Promise<boolean> {
  return await withDbClient(async (client) => {
    const result = await client.query(
      `SELECT u.preferred_mfa_method = 'webauthn' AND EXISTS (
         SELECT 1 FROM mfa_methods m
         WHERE m.user_id = u.id AND m.type = 'webauthn' AND m.confirmed_at IS NOT NULL
       ) AS prefers_webauthn
       FROM users u WHERE u.email = $1;`,
      [email]
    )
    return result.rows[0]?.prefers_webauthn ?? false
  })
}

// The TOTP seed E2E helpers enroll (scripts/lib/cli-e2e/mfa.sh uses the same one for admin).
const E2E_TOTP_SECRET = 'K745D33R6A3NCWP5C3NYDQMBQF5ZFFHU'

async function resetMfaAndSetupTotp(client: Client, email: string) {
  const userResult = await client.query('SELECT id FROM users WHERE email = $1;', [email])
  const userId: string | undefined = userResult.rows[0]?.id
  if (!userId) {
    throw new Error(`User ${email} not found`)
  }

  // First reset any existing MFA state
  await client.query(
    'DELETE FROM mfa_methods WHERE user_id = (SELECT id FROM users WHERE email = $1);',
    [email]
  )
  await client.query(
    'DELETE FROM mfa_backup_codes WHERE user_id = (SELECT id FROM users WHERE email = $1);',
    [email]
  )

  // Insert a confirmed TOTP method, encrypted as the gateway stores it
  await client.query(
    `INSERT INTO mfa_methods (user_id, type, secret, label, created_at, confirmed_at, last_used_at)
       VALUES ($1, 'totp', $2, 'Authenticator App', NOW(), NOW(), NULL);`,
    [userId, encryptMfaSecret(userId, E2E_TOTP_SECRET)]
  )

  // Generate backup codes
  const backupCodes = [
    'BACKUP01',
    'BACKUP02',
    'BACKUP03',
    'BACKUP04',
    'BACKUP05',
    'BACKUP06',
    'BACKUP07',
    'BACKUP08',
    'BACKUP09',
    'BACKUP10',
  ]
  for (const code of backupCodes) {
    await client.query(
      `INSERT INTO mfa_backup_codes (user_id, code_hash, used_at, created_at)
         VALUES (
           (SELECT id FROM users WHERE email = $1),
           $2,
           NULL,
           NOW()
         );`,
      [email, code]
    )
  }

  // Mark user as MFA enrolled and set default preferred method to TOTP
  await client.query(
    'UPDATE users SET mfa_enrolled = TRUE, preferred_mfa_method = $2 WHERE email = $1;',
    [email, 'totp']
  )
}

export async function setupTotpMfaForUser(email: string) {
  await withDbClient(async (client) => {
    await resetMfaAndSetupTotp(client, email)
  })
}

/**
 * Marks the user's active sessions as having completed their MFA challenge, which is the state a
 * real UI enrollment or challenge leaves behind. Use after enrolling MFA directly in the database
 * for a user who is already logged in. The step-up timestamp is left alone so step-up prompts
 * still appear where a test expects them.
 */
export async function markSessionsMfaVerified(email: string) {
  await withDbClient(async (client) => {
    await client.query(
      `UPDATE user_sessions
          SET mfa_verified_at = COALESCE(mfa_verified_at, NOW())
        WHERE user_id = (SELECT id FROM users WHERE email = $1)
          AND revoked_at IS NULL;`,
      [email]
    )
  })
}

export async function setupBothMfaMethodsForUser(email: string) {
  await withDbClient(async (client) => {
    await resetMfaAndSetupTotp(client, email)

    // Insert WebAuthn method (using real Yubikey credential from dev database)
    await client.query(
      `INSERT INTO mfa_methods (user_id, type, credential_id, public_key, label, created_at, confirmed_at, last_used_at)
       VALUES (
         (SELECT id FROM users WHERE email = $1),
         'webauthn',
         decode('b08fa0de532b22a9537c63309329c7cad86d8f4c72dc3f05f94e9f7d2d8acfe9e5a9d9a88794e2a8f4bd3de69371ed17ae2e0229e4ed9f37896381a322a1016f', 'hex'),
         decode('a5010203262001215820debc463a75d894212b5b9717110b10c330217872751093370c2cf78a3fd25d7b2258208f4e7ecfdc836e2984883b666666b54306151e9f785b0935e9415d9cd3baeea6', 'hex'),
         'Security Key',
         NOW(),
         NOW(),
         NULL
       );`,
      [email]
    )
  })
}

// Deploy approvals are bound to full 40-character commit SHAs.
const E2E_DEPLOY_COMMIT_SHA = 'abc123de'.repeat(5)

export async function createPendingDeployApprovalRequest(): Promise<string> {
  return await withDbClient(async (client) => {
    // Get admin user ID for the token
    const adminResult = await client.query(
      "SELECT id FROM users WHERE email = 'admin@example.com' LIMIT 1;"
    )
    if (adminResult.rows.length === 0) {
      throw new Error('Admin user not found')
    }
    const adminUserId = adminResult.rows[0].id

    // First ensure we have an API token to use as the target
    const tokenResult = await client.query(
      `INSERT INTO api_tokens (name, user_id, token_hash, permissions)
       VALUES ('E2E Test Token', $1, 'e2e_test_token_hash_' || gen_random_uuid(), '["deploy:*"]')
       ON CONFLICT (name) DO UPDATE SET permissions = EXCLUDED.permissions
       RETURNING id;`,
      [adminUserId]
    )

    let tokenId: number
    if (tokenResult.rows.length > 0) {
      tokenId = tokenResult.rows[0].id
    } else {
      // Token already exists, fetch it
      const existing = await client.query(
        "SELECT id FROM api_tokens WHERE name = 'E2E Test Token' LIMIT 1;"
      )
      tokenId = existing.rows[0].id
    }

    // Create a pending deploy approval request
    const result = await client.query(
      `INSERT INTO deploy_approval_requests (
         git_commit_hash,
         git_branch,
         message,
         app,
         target_api_token_id,
         status
       )
       VALUES (
         $2,
         'main',
         'E2E Test Deploy Request',
         'docspring',
         $1,
         'pending'
       )
       RETURNING public_id;`,
      [tokenId, E2E_DEPLOY_COMMIT_SHA]
    )

    return result.rows[0].public_id
  })
}

export async function deleteDeployApprovalRequest(publicId: string): Promise<void> {
  await withDbClient(async (client) => {
    await client.query('DELETE FROM deploy_approval_requests WHERE public_id = $1;', [publicId])
  })
}
