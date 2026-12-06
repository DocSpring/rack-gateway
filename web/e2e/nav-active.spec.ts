import { WebRoute } from '@/lib/routes'
import { expect, test } from './fixtures'
import { login } from './helpers'

test('sidebar nav link shows active styling', async ({ page }) => {
  await login(page)

  await page.goto(WebRoute('rack'))
  await page.getByRole('link', { name: 'Builds' }).waitFor({ state: 'visible' })
  await page.getByRole('link', { name: 'Builds' }).click()
  const builds = page.getByRole('link', { name: 'Builds' })
  await expect(builds).toHaveClass(/bg-accent/u)
  await expect(builds).toHaveClass(/text-foreground/u)
})

test.describe('on a phone', () => {
  test('the sidebar opens from the menu button and closes after navigating', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await login(page)
    await page.goto(WebRoute('rack'))

    const users = page.getByRole('link', { name: 'Users' })
    const menu = page.getByRole('button', { name: 'Open menu' })
    await expect(users).toBeHidden()
    await expect(menu).toHaveAttribute('aria-expanded', 'false')

    await menu.click()
    await expect(menu).toHaveAttribute('aria-expanded', 'true')
    await users.click()
    await expect(page).toHaveURL(/\/users$/u)
    await expect(users).toBeHidden()

    await menu.click()
    await expect(users).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(users).toBeHidden()

    await menu.click()
    await page.getByRole('button', { name: 'Close menu' }).click()
    await expect(users).toBeHidden()
  })

  test('a table wider than the screen scrolls sideways, not the page', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await login(page)
    await page.goto(WebRoute('processes'))

    const container = page.locator('[data-slot="table-container"]').first()
    await expect(container.locator('tbody tr').first()).toBeVisible()
    const widths = await container.evaluate((element) => ({
      table: element.scrollWidth,
      container: element.clientWidth,
      page: document.documentElement.scrollWidth,
    }))
    expect(widths.table).toBeGreaterThan(widths.container)
    expect(widths.page).toBeLessThanOrEqual(390)

    // Its last column is reachable by scrolling the table
    await container.evaluate((element) => {
      element.scrollLeft = element.scrollWidth
    })
    await expect(container.locator('thead th').last()).toBeInViewport()
  })
})
