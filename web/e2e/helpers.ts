import type { Page } from '@playwright/test'
import { generateSync } from 'otplib'
import { WebRoute } from '@/lib/routes'
import {
  clearMfaAttempts,
  enforceMfaForUser,
  ensureAdminUser,
  expireStepUpForAllSessions,
  getPendingTotpSecret,
  getUserMfaSecret,
  getUserPrefersWebAuthn,
  markSessionsMfaVerified,
  resetMfaForUser,
  setupBothMfaMethodsForUser,
  setupTotpMfaForUser,
} from './db'
import { expect } from './fixtures'

type E2EWindow = Window &
  typeof globalThis & {
    __e2e_totpSecret?: string | null
    __e2e_clipboardStubbed?: boolean
  }

interface LoginOptions {
  /**
   * Display text of the mock OAuth user card to select.
   * Defaults to "Admin User" when omitted.
   */
  userCardText?: string
  /**
   * Email address for the mock OAuth user card. Defaults to the email matching the card text.
   */
  email?: string
  /**
   * When true (default), ensure the authenticated user has completed MFA enrollment
   * so gated routes remain accessible during tests. Disable for scenarios that
   * explicitly exercise the enrollment UX.
   */
  autoEnrollMfa?: boolean
}

const CARD_TEXT_TO_EMAIL: Record<string, string> = {
  'Admin User': 'admin@example.com',
  'Deployer User': 'deployer@example.com',
  'Viewer User': 'viewer@example.com',
  'Ops User': 'ops@example.com',
}

/**
 * Clicks the login button and waits for OAuth redirect.
 * Use this for testing the login button itself.
 * For full authentication flows, use login() instead.
 */
export async function clickLoginButton(page: Page) {
  const btn = page
    .getByTestId('login-cta')
    .or(page.getByRole('button', { name: /Continue with/iu }))
    .or(page.getByRole('link', { name: /Continue with/iu }))
  await expect(btn).toBeVisible({ timeout: 5000 })

  const navPromise = page.waitForURL(/oauth2\/v2\/auth|dev\/select-user/iu)
  await btn.click()
  await navPromise
}

export async function login(page: Page, options: LoginOptions = {}) {
  const { userCardText = 'Admin User', autoEnrollMfa = true } = options
  const email = options.email ?? CARD_TEXT_TO_EMAIL[userCardText] ?? 'admin@example.com'

  // console.log(`[LOGIN] Starting login for ${email}, page.context().baseURL = ${(page.context() as any)._options?.baseURL}`)

  // Clear MFA rate limit attempts before each login to prevent test pollution
  await clearMfaAttempts()

  await page.goto(WebRoute('login'))
  await page.evaluate(() => {
    const nonce = (window as unknown as { __nonce__?: string }).__nonce__
    const style = document.createElement('style')
    if (nonce) {
      style.setAttribute('nonce', nonce)
    }
    style.textContent = '[data-rht-toaster]{pointer-events:none !important;}'
    document.head.appendChild(style)
  })
  await clickLoginButton(page)

  const userCard = page.locator(`text=${userCardText}`)
  if (
    await userCard
      .first()
      .isVisible()
      .catch(() => false)
  ) {
    await userCard.first().click()
  }

  await expect
    .poll(async () => {
      const cookies = await page.context().cookies()
      return cookies.some((cookie) => cookie.name === 'session_token')
    })
    .toBeTruthy()

  await page.waitForURL(/app(?:\/|$)/u, { timeout: 15_000 })

  if (isOnMfaChallenge(page)) {
    await passLoginMfaChallenge(page, email)
  }

  if (autoEnrollMfa) {
    await ensureMfaEnrollment(page, { email })
  }
}

// A user who already has MFA lands on the challenge page. Complete it like a real user would, otherwise the session
// stays unverified and every API call is refused. For a user who prefers a security key, the page starts the key by
// itself (E2E mode mocks it) and moves on, so switching to a TOTP code would race it.
async function passLoginMfaChallenge(page: Page, email: string) {
  if (await getUserPrefersWebAuthn(email)) {
    await page.waitForURL((url) => !isOnMfaChallengeUrl(url), { timeout: 30_000 })
    return
  }
  const secret = await getUserMfaSecret(email)
  if (!secret) {
    throw new Error(`Login for ${email} reached the MFA challenge but no TOTP secret exists`)
  }
  await completeMfaChallenge(page, secret)
}

export function isOnMfaChallengeUrl(url: URL): boolean {
  return url.pathname.includes('/auth/mfa/challenge')
}

export function isOnMfaChallenge(page: Page): boolean {
  return isOnMfaChallengeUrl(new URL(page.url()))
}

/**
 * Completes the MFA challenge page with a TOTP code, the way a user would, and waits until the
 * browser has left the challenge page.
 */
export async function completeMfaChallenge(
  page: Page,
  secret: string,
  options: { trustDevice?: boolean } = {}
) {
  await clearMfaAttempts()

  const codeInput = page.getByLabel('Verification code')
  const useTotpButton = page.getByRole('button', { name: /Use authenticator app instead/iu })
  await expect(codeInput.or(useTotpButton).first()).toBeVisible({ timeout: 10_000 })
  if (await useTotpButton.isVisible().catch(() => false)) {
    await useTotpButton.click()
  }
  await expect(codeInput).toBeVisible({ timeout: 5000 })

  if (options.trustDevice) {
    const trustCheckbox = page.getByLabel(/Trust this/iu)
    if (
      (await trustCheckbox.isVisible().catch(() => false)) &&
      !(await trustCheckbox.isChecked().catch(() => false))
    ) {
      await trustCheckbox.check()
    }
  }

  await typeOtpCode(page, page, generateSync({ secret }))
  await page.waitForURL((url) => !isOnMfaChallengeUrl(url), { timeout: 30_000 })
}

export async function resetMfaFor(email: string) {
  await resetMfaForUser(email)
}

export async function enforceMfaFor(email: string) {
  await enforceMfaForUser(email)
}

export async function clearStepUpSessions() {
  await expireStepUpForAllSessions()
  await clearMfaAttempts()
}

export async function waitForToastsToDisappear(page: Page) {
  const toasts = page.locator('[data-rht-toaster] :scope > *')
  await expect(toasts).toHaveCount(0, { timeout: 6000 })
}

/**
 * Types an OTP code digit by digit into the verification code input.
 * This properly triggers the auto-advance logic in the OTPInput component.
 * Looks for the input within the provided context (page or dialog).
 */
export async function typeOtpCode(
  _page: Page,
  context: Page | ReturnType<Page['getByRole']>,
  code: string
) {
  const fieldset = context.locator('[aria-label="Verification code"]')
  const inputs = fieldset.locator('input')
  const firstInput = inputs.first()
  await firstInput.click()
  const inputCount = await inputs.count()
  const digits = code.slice(0, inputCount).split('')
  for (let index = 0; index < digits.length; index += 1) {
    const targetInput = inputs.nth(index)
    await targetInput.click()
    await targetInput.fill(digits[index])
  }
}

export async function setupBothMfaMethods(email: string) {
  await ensureAdminUser()
  await setupBothMfaMethodsForUser(email)
}

export async function ensureMfaEnrollment(
  page: Page,
  options: { email?: string; useUi?: boolean } = {}
): Promise<string> {
  const email = options.email ?? 'admin@example.com'
  const useUi = options.useUi ?? false
  const existing = await getUserMfaSecret(email)
  if (existing) {
    return existing
  }

  if (useUi) {
    // Only navigate if we're not already on the account security page
    // (to preserve query parameters like ?redirect= that may have been set)
    const currentUrl = page.url()
    const hasRedirectParam = currentUrl.includes('redirect=')
    const isCliMode = currentUrl.includes('channel=cli')
    if (!currentUrl.includes('/account/security')) {
      await page.goto(WebRoute('account/security'))
    }
    await expect(page.getByRole('heading', { name: 'Account Security' })).toBeVisible()

    // With a redirect parameter or in CLI mode, the page navigates away after enrollment, so the
    // label dialog it may show first is left alone: clicking it would wait on a page that's gone.
    const navigatesAway = hasRedirectParam || isCliMode
    const secret = await startTotpEnrollmentViaUi(page, email, {
      dismissLabelDialog: !navigatesAway,
    })

    if (navigatesAway) {
      // Wait for navigation to complete (triggered by window.location.assign in the frontend)
      await page.waitForURL((url) => !url.pathname.includes('/account/security'), {
        timeout: 15_000,
      })
    } else {
      // No redirect - verify we stayed on the account security page with MFA enabled
      await expect(page.getByRole('heading', { name: 'Account Security' })).toBeVisible()
      const statusBadge = page.locator('[data-slot="card"]').first().getByText('Enabled')
      await expect(statusBadge).toBeVisible()
    }
    return secret
  }

  // Use DB helper for fast setup instead of UI flow. A real enrollment also completes the
  // session's MFA challenge, so mark the already-open session as verified.
  await setupTotpMfaForUser(email)
  await markSessionsMfaVerified(email)

  // Reload page to ensure frontend picks up the new MFA status (e.g. mfa_enrolled flag in user object)
  // Only reload if we are not already navigating/redirecting significantly
  try {
    await page.reload({ waitUntil: 'domcontentloaded' })
  } catch {
    // Ignore reload errors if page is closed/navigating
  }

  const secret = await getUserMfaSecret(email)
  if (!secret) {
    throw new Error(`Failed to setup MFA for ${email}`)
  }
  return secret
}

export async function satisfyMFAStepUpModal(
  page: Page,
  options: {
    email?: string
    secret?: string
    trustDevice?: boolean
    clearMfaAttempts?: boolean
    require?: boolean
  } = {}
): Promise<boolean> {
  const {
    email = 'admin@example.com',
    secret: secretOverride,
    trustDevice = false,
    require: requireDialog = true,
  } = options
  const shouldClearMfaAttempts = options.clearMfaAttempts ?? true

  if (shouldClearMfaAttempts) {
    await clearMfaAttempts()
  }

  const dialog = page.getByRole('dialog', { name: /Multi-Factor Authentication Required/iu })
  await dialog.waitFor({ state: 'visible', timeout: requireDialog ? 5000 : 2000 })

  const secret = secretOverride ?? (await getUserMfaSecret(email))
  if (!secret) {
    throw new Error(`No confirmed TOTP secret found for ${email}. Ensure ensureMfaEnrollment ran.`)
  }

  // Check if the modal is in WebAuthn mode (showing "Authenticate with Security Key" button)
  // If so, switch to TOTP mode by clicking "Use authenticator app instead"
  const webAuthnButton = dialog.getByRole('button', { name: /Authenticate with Security Key/iu })
  const isWebAuthnMode = await webAuthnButton.isVisible().catch(() => false)

  if (isWebAuthnMode) {
    const switchToTotpButton = dialog.getByRole('button', {
      name: /Use authenticator app instead/iu,
    })
    await switchToTotpButton.click()
    await expect(dialog.getByLabel(/Verification code/iu)).toBeVisible({ timeout: 2000 })
  }

  // Wait for the input field to be ready (after switching if needed)
  const input = dialog.getByLabel(/Verification code/iu)
  await expect(input).toBeVisible({ timeout: 2000 })

  const trustCheckbox = dialog.getByLabel(/Trust this/iu)
  const checkboxExists = await trustCheckbox.isVisible().catch(() => false)
  if (checkboxExists) {
    const checked = await trustCheckbox.isChecked().catch(() => false)
    if (trustDevice && !checked) {
      await trustCheckbox.check()
    } else if (!trustDevice && checked) {
      await trustCheckbox.uncheck()
    }
  }

  const code = generateSync({ secret })
  await typeOtpCode(page, dialog, code)

  const confirmButton = dialog.getByRole('button', { name: /Confirm|Verify|Continue/iu })
  const hasConfirmButton = await confirmButton.isVisible({ timeout: 1000 }).catch(() => false)
  if (hasConfirmButton) {
    await confirmButton.click()
  }

  // Wait for the dialog to close after auto-submit
  await expect(dialog).toBeHidden({ timeout: 10_000 })
  return true
}

export async function startTotpEnrollmentViaUi(
  page: Page,
  email = 'admin@example.com',
  options: { dismissLabelDialog?: boolean; resetAttempted?: boolean } = {}
): Promise<string> {
  const dismissLabelDialog = options.dismissLabelDialog ?? true
  const resetAttempted = options.resetAttempted ?? false
  // console.log(`[START_TOTP_ENROLLMENT] Starting for ${email}`)
  await page.evaluate(() => {
    const globalWindow = window as unknown as E2EWindow
    globalWindow.__e2e_totpSecret = null
    if (globalWindow.__e2e_clipboardStubbed) return

    const stub = (text: string) => {
      const win = window as unknown as E2EWindow
      win.__e2e_totpSecret = text
      return Promise.resolve()
    }

    navigator.clipboard.writeText = stub as typeof navigator.clipboard.writeText
    globalWindow.__e2e_clipboardStubbed = true
  })

  const enableButton = page.getByRole('button', { name: /^Enable MFA$/u })
  const addMethodButton = page.getByRole('button', { name: /^Add Method$/u })

  const enableVisible = await enableButton.isVisible({ timeout: 1500 }).catch(() => false)
  const addVisible = enableVisible
    ? false
    : await addMethodButton.isVisible({ timeout: 1500 }).catch(() => false)

  if (enableVisible) {
    await enableButton.click()
  } else if (addVisible) {
    await addMethodButton.click()
  } else {
    if (!resetAttempted) {
      await resetMfaForUser(email)
      await page.reload()
      await expect(page.getByRole('heading', { name: 'Account Security' })).toBeVisible()
      return startTotpEnrollmentViaUi(page, email, {
        dismissLabelDialog,
        resetAttempted: true,
      })
    }
    const existingSecret = await getUserMfaSecret(email)
    if (existingSecret) {
      return existingSecret
    }
    throw new Error('MFA enrollment dialog did not open and no existing secret found')
  }

  const authenticatorButton = page.getByRole('button', { name: 'Authenticator app', exact: true })
  const authenticatorVisible = await authenticatorButton
    .isVisible({ timeout: 5000 })
    .catch(() => false)
  if (!authenticatorVisible) {
    const existingSecret = await getUserMfaSecret(email)
    if (existingSecret) {
      return existingSecret
    }
    throw new Error('Authenticator app option not available during enrollment')
  }

  await authenticatorButton.click()

  const enrollmentDialog = page.getByRole('dialog', {
    name: 'Enable Multi-Factor Authentication',
  })
  await expect(enrollmentDialog).toBeVisible()

  const copySecretButton = enrollmentDialog.getByRole('button', {
    name: 'Copy secret for manual entry',
  })
  await expect(copySecretButton).toBeVisible()
  await copySecretButton.click()

  await expect
    .poll(async () =>
      page.evaluate(() => {
        const win = window as unknown as E2EWindow
        return win.__e2e_totpSecret ?? ''
      })
    )
    .not.toEqual('')

  let secret = (await page.evaluate(() => {
    const win = window as unknown as E2EWindow
    return win.__e2e_totpSecret ?? null
  })) as string | null

  if (!secret) {
    secret = await pollPendingTotpSecret(email, 5000)
  }

  if (!secret) {
    throw new Error(`Failed to retrieve pending TOTP secret during enrollment for ${email}`)
  }

  // Confirming consumes the code's time step, so an earlier step-up in this time step would refuse it.
  await clearMfaAttempts()
  const code = generateSync({ secret })
  await typeOtpCode(page, enrollmentDialog, code)

  // Click the Confirm button (enrollment doesn't have auto-submit)
  await enrollmentDialog.getByRole('button', { name: /^Confirm$/u }).click()

  await expect(enrollmentDialog).toBeHidden()

  const editLabelDialog = page
    .getByRole('dialog', { name: 'Edit MFA Method Label' })
    .filter({ has: page.getByRole('heading', { name: 'Edit MFA Method Label' }) })
  const labelDialogVisible = await editLabelDialog.isVisible({ timeout: 1000 }).catch(() => false)
  if (labelDialogVisible && dismissLabelDialog) {
    await editLabelDialog
      .getByRole('button', { name: /^Save$/u })
      .click()
      .catch(() => {
        // Ignore click errors - button might be disabled or dialog closed
      })
  }

  return secret
}

async function pollPendingTotpSecret(email: string, timeoutMs = 5000): Promise<string | null> {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    const secret = await getPendingTotpSecret(email)
    if (secret) {
      return secret
    }
    await new Promise((resolve) => setTimeout(resolve, 150))
  }
  return null
}
