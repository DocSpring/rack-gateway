import { writeFileSync } from 'node:fs'
import { test as base, expect as playwrightExpect } from '@playwright/test'
import { format } from 'prettier'
import { APIRoute, WebRoute } from '@/lib/routes'

const parseList = (value?: string) =>
  value
    ? value
        .split(',')
        .map((entry) => entry.trim())
        .filter((entry) => entry.length > 0)
    : []

// Type for expected errors that tests can specify
export interface ExpectedError {
  pattern: RegExp
  description?: string
}

export const test = base.extend<{ expectedErrors: ExpectedError[] }>({
  // Console errors a test expects, which don't fail it: an option, set with test.use({ expectedErrors: [...] })
  expectedErrors: [[], { option: true }],

  // Override baseURL per worker for parallel test shards
  // Only uses multiple ports when E2E_GATEWAY_PORTS is set (by task web:e2e)
  // When running tests manually, uses single port on 9447
  baseURL: async ({}, use, testInfo) => {
    // console.log('[FIXTURE baseURL] Starting baseURL fixture')
    const ports = parseList(process.env.E2E_GATEWAY_PORTS)
    const databaseUrls = parseList(process.env.E2E_DATABASE_URLS)

    // console.log(`[FIXTURE baseURL] E2E_GATEWAY_PORTS=${process.env.E2E_GATEWAY_PORTS}`)
    // console.log(`[FIXTURE baseURL] Parsed ports: ${JSON.stringify(ports)}`)
    // console.log(`[FIXTURE baseURL] workerIndex=${testInfo.parallelIndex}`)

    // If E2E_GATEWAY_PORTS not set, use single port for all workers
    if (ports.length === 0) {
      const singlePort = process.env.TEST_GATEWAY_PORT || '9447'
      // console.log(`[FIXTURE baseURL] No ports configured, using single port: ${singlePort}`)
      await use(`http://localhost:${singlePort}`)
      return
    }

    // Multiple ports configured - distribute workers across ports
    const workerIndex = testInfo.parallelIndex
    const index = workerIndex % ports.length
    const baseURL = `http://localhost:${ports[index]}`

    // console.log(`[FIXTURE baseURL] Worker ${workerIndex} using port ${ports[index]} (index ${index}), baseURL: ${baseURL}`)

    // CRITICAL: Set E2E_DATABASE_URL for this worker so database helpers connect to the right shard
    const originalDatabaseUrl = process.env.E2E_DATABASE_URL
    if (databaseUrls.length > 0) {
      process.env.E2E_DATABASE_URL = databaseUrls[index]
      // console.log(`[FIXTURE baseURL] Worker ${workerIndex} set E2E_DATABASE_URL to: ${databaseUrls[index]}`)
    }

    await use(baseURL)

    // Restore original database URL
    if (originalDatabaseUrl) {
      process.env.E2E_DATABASE_URL = originalDatabaseUrl
    } else {
      delete process.env.E2E_DATABASE_URL
    }
  },

  page: async ({ page, expectedErrors }, use, testInfo) => {
    // Mock WebAuthn API to prevent real hardware calls in E2E tests
    await page.addInitScript(() => {
      // Override navigator.credentials to return mock responses
      if (navigator.credentials) {
        const originalGet = navigator.credentials.get.bind(navigator.credentials)
        const originalCreate = navigator.credentials.create.bind(navigator.credentials)

        navigator.credentials.get = async (options?: CredentialRequestOptions) => {
          // Check if this is a WebAuthn request
          if (options && 'publicKey' in options) {
            // Return mock credential for assertion - backend E2E_TEST_MODE will handle it
            const mockCredential = {
              id: 'e2e-mock-credential-id',
              type: 'public-key',
              rawId: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]).buffer,
              authenticatorAttachment: null,
              response: {
                clientDataJSON: new Uint8Array([10, 11, 12, 13]).buffer,
                authenticatorData: new Uint8Array([20, 21, 22, 23]).buffer,
                signature: new Uint8Array([30, 31, 32, 33]).buffer,
                userHandle: null,
              },
              getClientExtensionResults: () => ({}),
              toJSON: () => ({
                id: 'e2e-mock-credential-id',
                type: 'public-key',
                rawId: 'AQIDBAUGBwg',
                clientExtensionResults: {},
                response: {
                  clientDataJSON: 'CgsMDQ',
                  authenticatorData: 'FBUWFw',
                  signature: 'Hh8gIQ',
                },
              }),
            } as PublicKeyCredential
            return Promise.resolve(mockCredential)
          }
          return await originalGet(options)
        }

        navigator.credentials.create = async (options?: CredentialCreationOptions) => {
          if (options && 'publicKey' in options) {
            // Return mock credential for registration
            const mockCredential = {
              id: 'e2e-mock-credential-id',
              type: 'public-key',
              rawId: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]).buffer,
              authenticatorAttachment: null,
              response: {
                clientDataJSON: new Uint8Array([10, 11, 12, 13]).buffer,
                attestationObject: new Uint8Array([20, 21, 22, 23]).buffer,
              },
              getClientExtensionResults: () => ({}),
              toJSON: () => ({
                id: 'e2e-mock-credential-id',
                type: 'public-key',
                rawId: 'AQIDBAUGBwg',
                clientExtensionResults: {},
                response: {
                  clientDataJSON: 'CgsMDQ',
                  attestationObject: 'FBUWFw',
                  authenticatorData: 'FBUWFw',
                  publicKeyAlgorithm: -7,
                  transports: [],
                },
              }),
            } as PublicKeyCredential
            return Promise.resolve(mockCredential)
          }
          return await originalCreate(options)
        }
      }
    })

    const errors: string[] = []

    await page.addInitScript(() => {
      const globalObject = window as unknown as Record<string, unknown>
      globalObject.__e2e_last_mfa_enroll = null

      const originalFetch = window.fetch.bind(window)
      window.fetch = async (...args) => {
        const response = await originalFetch(...args)
        try {
          const [requestInfo] = args
          const url = requestInfo instanceof Request ? requestInfo.url : String(requestInfo)
          if (url.includes('/auth/mfa/enroll/totp/start') && response.ok) {
            response
              .clone()
              .json()
              .then((data) => {
                globalObject.__e2e_last_mfa_enroll = data
              })
              .catch((err) => console.error('Failed to capture fetch TOTP response', err))
          }
        } catch (err) {
          console.error('Failed to inspect fetch request', err)
        }
        return response
      }

      const originalOpen = XMLHttpRequest.prototype.open
      const patchedOpen = function (
        this: XMLHttpRequest,
        ...args: Parameters<typeof originalOpen>
      ) {
        const [method, url] = args
        const urlString = typeof url === 'string' ? url : url.toString()

        ;(this as any).__e2e_capture_totp =
          typeof method === 'string' &&
          method.toUpperCase() === 'POST' &&
          urlString.includes('/auth/mfa/enroll/totp/start')

        if ((this as any).__e2e_capture_totp === true) {
          // TOTP capture logic handled elsewhere
        }

        return originalOpen.apply(this, args)
      }
      XMLHttpRequest.prototype.open = patchedOpen as typeof XMLHttpRequest.prototype.open

      const originalSend = XMLHttpRequest.prototype.send
      XMLHttpRequest.prototype.send = function (...args) {
        if ((this as any).__e2e_capture_totp) {
          this.addEventListener('load', function () {
            try {
              const xhr = this as XMLHttpRequest
              const raw =
                xhr.responseType && xhr.responseType !== 'text' ? xhr.response : xhr.responseText
              if (!raw) return
              const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw
              globalObject.__e2e_last_mfa_enroll = parsed
            } catch (err) {
              console.error('Failed to capture TOTP enrollment response', err)
            }
          })
        }
        return originalSend.apply(this, args)
      }
    })

    // Log 4xx/5xx responses with URL and a short body snippet
    page.on('response', async (resp) => {
      const status = resp.status()
      if (status >= 400) {
        const req = resp.request()
        const method = req.method()
        const url = resp.url()
        const debugAuth = (process.env.LOG_LEVEL || '').toLowerCase() === 'debug'
        if (status === 401 && url.includes(APIRoute('info')) && !debugAuth) {
          return
        }

        // Suppress expected 401s from CLI-only proxy endpoints
        if (status === 401 && !url.includes('/')) {
          return
        }

        let body = ''
        try {
          body = await resp.text()
        } catch {
          // Ignore parse errors - body might not be text
        }
        const snippet = body ? body.slice(0, 200).replace(/\s+/gu, ' ').trim() : ''

        if (status === 403 && snippet.includes('mfa_enrollment_required')) {
          return
        }

        if (status === 401 && url.includes(APIRoute('info'))) return

        // Suppress expected 400s from WebAuthn verify when no method enrolled (E2E mode)
        if (status === 400 && url.includes('/mfa/verify')) {
          return
        }

        console.log(`[resp ${status}] ${method} ${url}${snippet ? ` body="${snippet}"` : ''}`)
      }
    })
    page.on('console', (msg) => {
      const text = msg.text()
      // Suppress generic 401 console noise entirely (expected before login)
      const isGeneric401 =
        /the server responded with a status of 401 \(Unauthorized\)\s*$/iu.test(text) ||
        /\b401\b/iu.test(text)
      if (isGeneric401) return
      // Suppress generic 403 console noise (expected MFA/auth checks)
      const isGeneric403 = /status of 403 \(Forbidden\)/iu.test(text)
      if (isGeneric403) return
      if (msg.type() === 'debug' && text.includes('[vite] connect')) return
      if (
        msg.type() === 'info' &&
        text.includes('Download the React DevTools for a better development experience')
      )
        return

      // For CSP violations, print full error with stack trace
      if (msg.type() === 'error' && /Content Security Policy|CSP/iu.test(text)) {
        console.log('console:', msg.type(), text)
        const loc = msg.location()
        console.log(`  at ${loc.url}:${loc.lineNumber}:${loc.columnNumber}`)
      } else {
        // Always print console logs for diagnosis (after suppression checks)
        console.log('console:', msg.type(), text)
      }

      if (msg.type() === 'error') {
        // Check if error matches any expected error patterns
        if (expectedErrors) {
          const isExpected = expectedErrors.some((expected) => expected.pattern.test(text))
          if (isExpected) return
        }

        // Ignore all 401/Unauthorized console errors (expected before login)
        const is401 = /\b401\b/iu.test(text) || /Unauthorized/iu.test(text)
        if (is401) return
        if (/mfa_enrollment_required/iu.test(text)) return
        // Ignore generic 400 errors (likely from WebAuthn when no method enrolled in E2E mode)
        const isGeneric400 = /status of 400 \(Bad Request\)/iu.test(text)
        if (isGeneric400) return
        const isDevModule502 =
          /status of 502 \(Bad Gateway\)/iu.test(text) && text.includes(WebRoute('/'))
        if (isDevModule502) return
        errors.push(`console.${msg.type()}: ${text}`)
      }
    })
    page.on('pageerror', (err) => {
      console.log('pageerror:', err)
      errors.push(`pageerror: ${String(err)}`)
    })
    await use(page)

    // Save HTML snapshot on failure
    if (testInfo.status !== testInfo.expectedStatus) {
      const htmlPath = testInfo.outputPath('page-content.html')
      const html = await page.content()
      // Format HTML for readability
      const formatted = await format(html, { parser: 'html', printWidth: 120 })
      writeFileSync(htmlPath, formatted)
      testInfo.attachments.push({ name: 'page-html', path: htmlPath, contentType: 'text/html' })
    }

    if (errors.length > 0) {
      throw new Error(`JS errors detected during test:\n${errors.join('\n')}`)
    }
  },
})

export const expect = playwrightExpect
