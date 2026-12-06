import { mkdirSync } from 'node:fs'
import path from 'node:path'
import type { Page } from '@playwright/test'
import { WebRoute } from '@/lib/routes'
import type { AggregatedAuditSeed } from '../db'
import { cleanupE2eArtifacts, ensureAdminUser, seedAggregatedAuditLog } from '../db'
import { expect, test } from '../fixtures'
import { login } from '../helpers'

// The web UI's main screens, sent to VisualCI (visualci.yml) by the E2E workflow. A changed screen never fails this
// spec: VisualCI's check on the pull request waits until someone reviews the change. Only runs with
// E2E_SCREENSHOTS=1 (playwright.config.ts), on a fresh test database, before the rest of the suite.
//
// Two runs of the same commit must match, so:
// - the browser's clock is fixed at the run's start, and the mock rack lists its data at times counted back from
//   when it started, so lists that merge several apps' answers come out in the same order;
// - what still changes (relative times, response times) is drawn as a plain block (MASK_STYLE);
// - animations are off and the caret hidden;
// - requests to anything but the local test stack are refused, so nothing outside it draws on a screen;
// - the audit screens show a fixed set of entries (AUDIT_SEEDS), not the run's own requests, whose number, order
//   and status depend on timing.

const OUTPUT_DIR = path.join(process.cwd(), 'screenshots')
const FROZEN_AT = new Date()

const VIEWPORTS = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'mobile', width: 390, height: 844 },
] as const

// The audit screens show the viewer's entries: a fixed set seeded before the run (AUDIT_SEEDS). The viewer never signs
// in during the run, so none of the run's own requests are among them.
const AUDIT_USER = { userEmail: 'viewer@example.com', userName: 'Viewer User' }
const AUDIT_SEEDS: Partial<AggregatedAuditSeed>[] = [
  { action: 'app.list', resource: 'all', resourceType: 'app', eventCount: 4 },
  { action: 'process.list', resource: 'web', resourceType: 'process' },
  { action: 'env.list', resource: 'web', resourceType: 'env' },
  {
    action: 'build.create',
    resource: 'web',
    resourceType: 'build',
    status: 'failed',
    httpStatus: 500,
  },
  {
    action: 'app.delete',
    resource: 'api',
    resourceType: 'app',
    status: 'denied',
    rbacDecision: 'deny',
    httpStatus: 403,
  },
  {
    action: 'user.read',
    actionType: 'gateway',
    resource: 'viewer@example.com',
    resourceType: 'user',
  },
]

const SEEDED_EVENT_IDS_FROM = 1_000_000_000

async function seedAuditLogs() {
  await cleanupE2eArtifacts()
  await ensureAdminUser()
  const seededAt = Date.now()
  for (const [index, seed] of AUDIT_SEEDS.entries()) {
    // Far past the run's own events: the reset restarts their IDs at 1, and a request's result takes over the
    // aggregated row whose last event is the request's attempt, so a seeded row with a low ID would turn into one of
    // the screenshot run's own requests.
    const eventId = SEEDED_EVENT_IDS_FROM + (index + 1) * 10
    const eventCount = seed.eventCount ?? 1
    await seedAggregatedAuditLog({
      ...AUDIT_USER,
      firstEventId: eventId,
      lastEventId: eventId + eventCount - 1,
      eventCount,
      // A minute apart, the first one newest
      seenAt: new Date(seededAt - (index + 1) * 60_000),
      ...seed,
    })
  }
}

// The signed-in screens, by file name and path under the app. Background jobs isn't one: its rows are the gateway's
// own periodic jobs, whose number, IDs and times depend on when the run starts.
const SCREENS: [name: string, route: string][] = [
  ['rack', 'rack'],
  ['apps', 'apps'],
  ['app-services', 'apps/web/services'],
  ['app-processes', 'apps/web/processes'],
  ['app-builds', 'apps/web/builds'],
  ['app-releases', 'apps/web/releases'],
  ['app-env', 'apps/web/env'],
  ['app-settings', 'apps/web/settings'],
  ['instances', 'instances'],
  ['builds', 'builds'],
  ['releases', 'releases'],
  ['processes', 'processes'],
  ['users', 'users'],
  ['user', `users/${AUDIT_USER.userEmail}`],
  ['api-tokens', 'api-tokens'],
  ['deploy-approval-requests', 'deploy-approval-requests'],
  ['audit-logs', `audit-logs?user=${AUDIT_USER.userEmail}&range=30d`],
  ['settings', 'settings'],
  ['integrations', 'integrations'],
  ['account-security', 'account/security'],
]

// What changes from run to run: elements marked data-screenshot-mask (relative times, which count from when the
// stack started or a row was written, the audit log's average response time, and the sidebar's version and commit,
// which every commit changes) and <time> elements. They're drawn
// as blocks of one fixed width, so a different value doesn't change a column's width or wrap a line either.
const MASK_STYLE = `[data-screenshot-mask], time {
  display: inline-block !important;
  width: 9em !important;
  overflow: hidden !important;
  white-space: nowrap !important;
  vertical-align: bottom !important;
  color: transparent !important;
  background: #d4d4d8 !important;
}`

// The test stack: the gateway and the mock OAuth server, each on its own localhost port.
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1'])

async function prepare(page: Page) {
  await page.route('**/*', (route) =>
    LOCAL_HOSTS.has(new URL(route.request().url()).hostname) ? route.continue() : route.abort()
  )
  await page.clock.setFixedTime(FROZEN_AT)
}

// The gateway's CSP refuses styles without its nonce, Playwright's screenshot `style` option among them, so the mask
// style goes in as a <style> element carrying the page's nonce (as login() does).
async function addMaskStyle(page: Page) {
  await page.evaluate((css) => {
    const style = document.createElement('style')
    const nonce = (window as unknown as { __nonce__?: string }).__nonce__
    if (nonce) {
      style.setAttribute('nonce', nonce)
    }
    style.textContent = css
    document.head.appendChild(style)
  }, MASK_STYLE)
}

async function capture(page: Page, name: string) {
  await page.waitForLoadState('networkidle')
  await addMaskStyle(page)
  await expect(page.locator('[aria-busy="true"], .animate-spin')).toHaveCount(0)
  await page.screenshot({
    path: path.join(OUTPUT_DIR, `${name}.png`),
    fullPage: true,
    animations: 'disabled',
    caret: 'hide',
  })
}

test.describe.configure({ mode: 'serial' })

// The integrations page asks for the Slack integration, which answers 404 when none is connected.
test.use({
  expectedErrors: [
    {
      pattern: /Failed to load resource: the server responded with a status of 404 \(Not Found\)/iu,
      description: 'No Slack integration on the integrations page',
    },
  ],
})

test.beforeAll(async () => {
  mkdirSync(OUTPUT_DIR, { recursive: true })
  await seedAuditLogs()
})

for (const viewport of VIEWPORTS) {
  test(`screens at ${viewport.name} size`, async ({ page }) => {
    test.setTimeout(180_000)
    await page.setViewportSize({ width: viewport.width, height: viewport.height })
    await prepare(page)

    await page.goto(WebRoute('login'))
    await capture(page, `${viewport.name}/login`)

    await login(page)
    for (const [name, route] of SCREENS) {
      await page.goto(WebRoute(route))
      await capture(page, `${viewport.name}/${name}`)
    }

    // On a phone the sidebar is a drawer: the menu, open
    const menu = page.getByRole('button', { name: 'Open menu' })
    if (await menu.isVisible()) {
      await page.goto(WebRoute('rack'))
      await menu.click()
      await capture(page, `${viewport.name}/navigation-menu`)
    }
  })
}
