import { expect, test } from './fixtures'
import { login } from './helpers'

test('visit global Processes page', async ({ page }) => {
  await login(page)
  await page.goto('/app/processes')
  await expect(page.getByRole('heading', { name: /Processes/iu })).toBeVisible()
  // Either table or empty/loading state should render without JS errors
  const table = page.getByRole('table')
  const loading = page.getByText(/Loading processes/iu)
  const spinner = page.locator('[data-slot="card"] .animate-spin')
  const empty = page.getByText(/No processes found/iu)
  await expect(table.or(loading).or(spinner).or(empty)).toBeVisible({ timeout: 5000 })
  await expect(table.or(empty)).toBeVisible({ timeout: 15_000 })
})

test('visit global Instances page', async ({ page }) => {
  await login(page)
  await page.goto('/app/instances')
  await expect(page.getByRole('heading', { name: /Instances/iu })).toBeVisible()
  const table = page.getByRole('table')
  const loading = page.getByText(/Loading instances/iu)
  const spinner = page.locator('[data-slot="card"] .animate-spin')
  const empty = page.getByText(/No instances found/iu)
  await expect(table.or(loading).or(spinner).or(empty)).toBeVisible({ timeout: 5000 })
  await expect(table.or(empty)).toBeVisible({ timeout: 15_000 })
})

test('visit global Builds page', async ({ page }) => {
  await login(page)
  await page.goto('/app/builds')
  await expect(page.getByRole('heading', { name: /Builds/iu })).toBeVisible()
  const table = page.getByRole('table')
  const loading = page.getByText(/Loading builds/iu)
  const spinner = page.locator('[data-slot="card"] .animate-spin')
  const empty = page.getByText(/No builds found/iu)
  await expect(table.or(loading).or(spinner).or(empty)).toBeVisible({ timeout: 5000 })
  await expect(table.or(empty)).toBeVisible({ timeout: 15_000 })
})

test('visit global Releases page', async ({ page }) => {
  await login(page)
  await page.goto('/app/releases')
  await expect(page.getByRole('heading', { name: /Releases/iu })).toBeVisible()
  const table = page.getByRole('table')
  const loading = page.getByText(/Loading releases/iu)
  const spinner = page.locator('[data-slot="card"] .animate-spin')
  const empty = page.getByText(/No releases found/iu)
  await expect(table.or(loading).or(spinner).or(empty)).toBeVisible({ timeout: 5000 })
  await expect(table.or(empty)).toBeVisible({ timeout: 15_000 })
})
