import { WebRoute } from '@/lib/routes'
import { expect, test } from './fixtures'
import { login } from './helpers'

test('sidebar nav link shows active styling', async ({ page }) => {
  await login(page)

  await page.goto(WebRoute('rack'))
  await page.getByRole('link', { name: 'Builds' }).waitFor({ state: 'visible' })
  await page.getByRole('link', { name: 'Builds' }).click()
  const builds = page.getByRole('link', { name: 'Builds' })
  await expect(builds).toHaveClass(/bg-accent/)
  await expect(builds).toHaveClass(/text-foreground/)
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
    await expect(page).toHaveURL(/\/users$/)
    await expect(users).toBeHidden()

    await menu.click()
    await expect(users).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(users).toBeHidden()

    await menu.click()
    await page.getByRole('button', { name: 'Close menu' }).click()
    await expect(users).toBeHidden()
  })
})
