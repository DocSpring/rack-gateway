import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MFAChallengePage } from './mfa-challenge-page'

const { cancelCliLogin, getCliLoginInitiator, verifyCliMfa } = vi.hoisted(() => ({
  cancelCliLogin: vi.fn(),
  getCliLoginInitiator: vi.fn(),
  verifyCliMfa: vi.fn(),
}))

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>()
  return { ...actual, cancelCliLogin, getCliLoginInitiator, verifyCliMfa }
})

vi.mock('../components/mfa-verification-form', () => ({
  MFAVerificationForm: ({
    onVerify,
  }: {
    onVerify: (params: { method: 'totp'; code: string; trust_device: boolean }) => Promise<void>
  }) => (
    <button
      onClick={() => {
        // Errors are surfaced by the page itself; the stub only swallows the rejection.
        onVerify({ method: 'totp', code: '123456', trust_device: false }).catch(
          (error: unknown) => error
        )
      }}
      type="button"
    >
      Verify
    </button>
  ),
}))

const assign = vi.fn()

function renderPage(search: string, children?: ReactNode) {
  vi.stubGlobal('location', { ...window.location, assign, search })
  const client = new QueryClient({ defaultOptions: { mutations: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <MFAChallengePage />
      {children}
    </QueryClientProvider>
  )
}

describe('MFAChallengePage CLI login', () => {
  beforeEach(() => {
    assign.mockReset()
    getCliLoginInitiator.mockResolvedValue({})
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.clearAllMocks()
  })

  it('shows where the gateway says the CLI login was started', async () => {
    getCliLoginInitiator.mockResolvedValue({ device: 'laptop.local', ip: '203.0.113.7' })
    // A crafted link can't choose what the page shows.
    renderPage('?state=gateway-state&device=trusted-laptop&ip=10.0.0.1')

    expect(await screen.findByTestId('cli-login-initiator')).toHaveTextContent(
      'Login started from laptop.local, IP 203.0.113.7'
    )
    expect(getCliLoginInitiator).toHaveBeenCalledWith('gateway-state')
  })

  it('names a sign-in from the phone app', async () => {
    getCliLoginInitiator.mockResolvedValue({
      device: 'Test iPhone',
      ip: '203.0.113.7',
      client: 'mobile',
    })
    renderPage('?state=gateway-state')

    expect(await screen.findByText('Approve Phone Sign-In')).toBeInTheDocument()
    expect(screen.getByTestId('cli-login-initiator')).toHaveTextContent(
      'If you did not just sign in on the Rack Gateway app, cancel this login.'
    )
  })

  it('hands the browser back to the CLI after MFA', async () => {
    verifyCliMfa.mockResolvedValue({ redirect: '/api/v1/auth/cli/return?state=gateway-state' })
    renderPage('?state=gateway-state')

    await userEvent.click(screen.getByRole('button', { name: 'Verify' }))

    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith('/api/v1/auth/cli/return?state=gateway-state')
    )
    expect(verifyCliMfa).toHaveBeenCalledWith({ state: 'gateway-state', code: '123456' })
  })

  it('cancels the login on the gateway and hands the browser back to the CLI', async () => {
    const loopback = 'http://127.0.0.1:54321/callback?error=cancelled&state=cli-state'
    cancelCliLogin.mockResolvedValue({ redirect: loopback })
    renderPage('?state=gateway-state')

    await userEvent.click(screen.getByRole('button', { name: 'Cancel Login' }))

    await waitFor(() => expect(assign).toHaveBeenCalledWith(loopback))
    expect(cancelCliLogin).toHaveBeenCalledWith({ state: 'gateway-state' })
  })

  it('shows an error instead of guessing the next step', async () => {
    verifyCliMfa.mockResolvedValue({ redirect: '' })
    renderPage('?state=gateway-state')

    await userEvent.click(screen.getByRole('button', { name: 'Verify' }))

    expect(await screen.findByText(/did not return the next login step/iu)).toBeInTheDocument()
    expect(assign).not.toHaveBeenCalled()
  })

  it("shows the gateway's own error codes, and a generic message for any other", async () => {
    const { unmount } = renderPage('?error=expired')
    expect(await screen.findByText(/This login session has expired/u)).toBeInTheDocument()
    unmount()

    renderPage('?error=Email+your+code+to+help@attacker.example')
    expect(await screen.findByText(/The login could not be completed/u)).toBeInTheDocument()
    expect(screen.queryByText(/attacker\.example/u)).not.toBeInTheDocument()
  })
})
