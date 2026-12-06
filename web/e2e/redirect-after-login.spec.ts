import type { Page } from '@playwright/test'
import { WebRoute } from '@/lib/routes'
import { expect, test } from './fixtures'
import { clickLoginButton, enforceMfaFor, resetMfaFor } from './helpers'

const ADMIN_EMAIL = 'admin@example.com'

// expireSession signs the browser out the way an expired session does. It leaves the app first: a page still open
// when the cookies go would get a 401 on its next request and redirect to sign in with its own returnTo, racing the
// test's next navigation.
async function expireSession(page: Page): Promise<void> {
  await page.goto('about:blank')
  await page.context().clearCookies()
}

test.describe('Redirect after login', () => {
  test.beforeEach(async () => {
    // Reset MFA for clean state - ensureMfaEnrollment in login() will set it up
    await resetMfaFor(ADMIN_EMAIL)
    // Require MFA for this user regardless of global settings left by earlier tests in the worker
    await enforceMfaFor(ADMIN_EMAIL)
  })

  test('unauthenticated visit to protected page includes returnTo in login redirect', async ({
    page,
  }) => {
    // Navigate to a protected page without authentication
    const targetPath = '/app/deploy-approval-requests'
    await page.goto(targetPath)

    // Should redirect to login page with returnTo parameter
    await expect(page).toHaveURL(/\/app\/login\?returnTo=/u, { timeout: 10_000 })

    const url = new URL(page.url())
    const returnTo = url.searchParams.get('returnTo')
    expect(returnTo).toBe(targetPath)
  })

  test('successful login redirects to original protected page after MFA enrollment', async ({
    page,
  }) => {
    // Navigate to a protected page without authentication
    const targetPath = '/app/deploy-approval-requests'
    await page.goto(targetPath)

    // Should redirect to login page with returnTo parameter
    await expect(page).toHaveURL(/\/app\/login\?returnTo=/u, { timeout: 10_000 })

    // Complete the OAuth login flow (click button and select user)
    await clickLoginButton(page)

    const userCard = page.locator('text=Admin User').first()
    await expect(userCard).toBeVisible()
    await userCard.click()

    // Wait for session cookie to be set
    await expect
      .poll(async () => {
        const cookies = await page.context().cookies()
        return cookies.some((cookie) => cookie.name === 'session_token')
      })
      .toBeTruthy()

    // After OAuth completes, user will be redirected to MFA enrollment flow
    // because they don't have MFA enrolled yet and it's required
    await page.waitForURL(
      (url) =>
        url.pathname.includes('/account/security') || url.pathname.includes('/auth/mfa/challenge'),
      { timeout: 10_000 }
    )

    // If we land on challenge page first, wait for redirect to account/security
    if (page.url().includes('/auth/mfa/challenge')) {
      await page.waitForURL((url) => url.pathname.includes('/account/security'), {
        timeout: 10_000,
      })
    }

    // Complete MFA enrollment
    const { ensureMfaEnrollment } = await import('./helpers')
    await ensureMfaEnrollment(page, { useUi: true })

    // After enrollment, should redirect back to the original target page
    await expect(page).toHaveURL(targetPath, { timeout: 10_000 })

    // Verify we're actually on the deploy approvals page
    await expect(page.getByRole('heading', { name: /Deploy Approvals/iu })).toBeVisible()
  })

  test('invalid returnTo (external URL) is ignored and redirects to default page', async ({
    page,
  }) => {
    // Try to login with an invalid returnTo (external URL)
    await page.goto(`${WebRoute('login')}?returnTo=https://evil.com/phishing`)

    // Complete the OAuth login flow
    await clickLoginButton(page)

    const userCard = page.locator('text=Admin User').first()
    await expect(userCard).toBeVisible()
    await userCard.click()

    // Wait for session cookie to be set
    await expect
      .poll(async () => {
        const cookies = await page.context().cookies()
        return cookies.some((cookie) => cookie.name === 'session_token')
      })
      .toBeTruthy()

    // Should be redirected to MFA enrollment (account/security) or default page
    // NOT to the evil URL
    await page.waitForURL(
      (url) =>
        url.pathname.includes('/app/rack') ||
        url.pathname.includes('/account/security') ||
        url.pathname.includes('/auth/mfa/challenge'),
      { timeout: 10_000 }
    )

    // Make sure we're NOT on the evil URL
    expect(page.url()).not.toContain('evil.com')
    expect(page.url()).not.toContain('phishing')
  })

  test('returnTo that is not an app path is ignored and redirects to default page', async ({
    page,
  }) => {
    // Try to login with a returnTo that doesn't start with /app/
    await page.goto(`${WebRoute('login')}?returnTo=/auth/callback`)

    // Complete the OAuth login flow
    await clickLoginButton(page)

    const userCard = page.locator('text=Admin User').first()
    await expect(userCard).toBeVisible()
    await userCard.click()

    // Wait for session cookie to be set
    await expect
      .poll(async () => {
        const cookies = await page.context().cookies()
        return cookies.some((cookie) => cookie.name === 'session_token')
      })
      .toBeTruthy()

    // Should be redirected to MFA enrollment or default page
    // NOT to /auth/callback
    await page.waitForURL(
      (url) =>
        url.pathname.includes('/app/rack') ||
        url.pathname.includes('/account/security') ||
        url.pathname.includes('/auth/mfa/challenge'),
      { timeout: 10_000 }
    )

    // Make sure we're NOT on /auth/callback
    expect(page.url()).not.toContain('/auth/callback')
  })

  test('returnTo is preserved through MFA enrollment flow', async ({ page }) => {
    // Start at a protected page (unauthenticated)
    const targetPath = '/app/users'
    await page.goto(targetPath)

    // Should redirect to login with returnTo
    await expect(page).toHaveURL(/\/app\/login\?returnTo=/u, { timeout: 10_000 })
    expect(new URL(page.url()).searchParams.get('returnTo')).toBe(targetPath)

    // Complete OAuth flow
    await clickLoginButton(page)

    const userCard = page.locator('text=Admin User').first()
    await expect(userCard).toBeVisible()
    await userCard.click()

    // Wait for session cookie
    await expect
      .poll(async () => {
        const cookies = await page.context().cookies()
        return cookies.some((cookie) => cookie.name === 'session_token')
      })
      .toBeTruthy()

    // Will be redirected to MFA enrollment
    await page.waitForURL(
      (url) =>
        url.pathname.includes('/account/security') || url.pathname.includes('/auth/mfa/challenge'),
      { timeout: 10_000 }
    )

    if (page.url().includes('/auth/mfa/challenge')) {
      await page.waitForURL((url) => url.pathname.includes('/account/security'), {
        timeout: 10_000,
      })
    }

    // Complete MFA enrollment
    const { ensureMfaEnrollment } = await import('./helpers')
    await ensureMfaEnrollment(page, { useUi: true })

    // Should redirect to the original target path, not the default
    await expect(page).toHaveURL(targetPath, { timeout: 10_000 })
    await expect(page.getByRole('heading', { name: /Users/iu })).toBeVisible()
  })

  test('returnTo works for already-logged-in user navigating to new protected page', async ({
    page,
  }) => {
    // First, complete a full login with MFA enrollment
    const { login } = await import('./helpers')
    await login(page)

    // Verify we're logged in by navigating to a page
    await page.goto(WebRoute('rack'))
    await expect(page.getByRole('heading', { name: 'Rack', exact: true })).toBeVisible()

    await expireSession(page)

    // Try to navigate to a different protected page
    const targetPath = '/app/api-tokens'
    await page.goto(targetPath)

    // Should redirect to login with returnTo
    await expect(page).toHaveURL(/\/app\/login\?returnTo=/u, { timeout: 10_000 })
    expect(new URL(page.url()).searchParams.get('returnTo')).toBe(targetPath)

    // Complete OAuth flow (MFA already enrolled in database)
    await clickLoginButton(page)

    const userCard = page.locator('text=Admin User').first()
    await expect(userCard).toBeVisible()
    await userCard.click()

    // Wait for session cookie
    await expect
      .poll(async () => {
        const cookies = await page.context().cookies()
        return cookies.some((cookie) => cookie.name === 'session_token')
      })
      .toBeTruthy()

    // Should be redirected to MFA challenge page (user is enrolled but new session needs verification)
    await expect(page).toHaveURL(/\/app\/auth\/mfa\/challenge/u, { timeout: 10_000 })

    // Complete MFA challenge on the challenge page (not a modal)
    const { getUserMfaSecret } = await import('./db')
    const { typeOtpCode } = await import('./helpers')
    const secret = await getUserMfaSecret('admin@example.com')
    if (!secret) throw new Error('No MFA secret found for admin@example.com')

    const { generateSync } = await import('otplib')
    const code = generateSync({ secret })
    await typeOtpCode(page, page, code)

    // Auto-submits when all 6 digits are entered, wait for redirect to target page
    await expect(page).toHaveURL(targetPath, { timeout: 10_000 })
    await expect(page.getByRole('heading', { name: /API Tokens/iu })).toBeVisible()
  })

  // A Slack message links to its audit entry (?entry=<id>). Someone whose session has expired signs in and comes
  // back to the audit log with the entry open.
  test('returnTo keeps a linked audit entry through sign-in', async ({ page }) => {
    const { login, typeOtpCode } = await import('./helpers')
    const { getUserMfaSecret, latestAuditEventId } = await import('./db')
    await login(page)
    const entryId = String(await latestAuditEventId())
    const auditLogs = WebRoute('audit-logs')

    await expireSession(page)
    await page.goto(`${auditLogs}?entry=${entryId}`)

    await expect(page).toHaveURL(/\/app\/login\?returnTo=/u, { timeout: 10_000 })
    const returnTo = new URL(new URL(page.url()).searchParams.get('returnTo') ?? '', page.url())
    expect(returnTo.pathname).toBe(auditLogs)
    expect(returnTo.searchParams.get('entry')).toBe(entryId)

    await clickLoginButton(page)
    const userCard = page.locator('text=Admin User').first()
    await expect(userCard).toBeVisible()
    await userCard.click()

    await expect(page).toHaveURL(/\/app\/auth\/mfa\/challenge/u, { timeout: 10_000 })
    const secret = await getUserMfaSecret(ADMIN_EMAIL)
    if (!secret) throw new Error('No MFA secret found for admin@example.com')
    const { generateSync } = await import('otplib')
    await typeOtpCode(page, page, generateSync({ secret }))

    await expect(page).toHaveURL(
      (url) => url.pathname === auditLogs && url.searchParams.get('entry') === entryId,
      { timeout: 10_000 }
    )
    const dialog = page.getByRole('dialog')
    await expect(
      dialog.getByText('Detailed information for the selected audit log entry:')
    ).toBeVisible()

    // Closing the entry drops it from the URL, so a reload doesn't open it again.
    await dialog.getByRole('button', { name: 'Close' }).last().click()
    await expect(dialog).toBeHidden()
    await expect(page).toHaveURL(
      (url) => url.pathname === auditLogs && !url.searchParams.has('entry')
    )
  })
})
