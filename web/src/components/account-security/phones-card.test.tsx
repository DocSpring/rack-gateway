import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { PhonesCard } from './phones-card'

const { deviceKeyApi } = vi.hoisted(() => ({
  deviceKeyApi: {
    listDeviceKeys: vi.fn(),
    confirmDeviceKey: vi.fn(),
    deleteDeviceKey: vi.fn(),
  },
}))

vi.mock('@/lib/device-keys-api', () => deviceKeyApi)

const renderCard = () => {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  )
  return render(<PhonesCard />, { wrapper })
}

describe('PhonesCard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    deviceKeyApi.listDeviceKeys.mockResolvedValue([
      {
        id: 'dk_pending',
        label: 'New Pixel',
        platform: 'android',
        created_at: '2026-12-01T00:00:00Z',
      },
      {
        id: 'dk_confirmed',
        label: 'Work iPhone',
        platform: 'ios',
        created_at: '2026-11-30T00:00:00Z',
        confirmed_at: '2026-11-30T00:05:00Z',
      },
    ])
  })

  it('confirms a waiting phone with the code it shows', async () => {
    deviceKeyApi.confirmDeviceKey.mockResolvedValue({ id: 'dk_pending' })
    const user = userEvent.setup()
    renderCard()

    const input = await screen.findByLabelText('Code shown on New Pixel')
    expect(screen.getByText(/waiting for its code/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Code shown on Work iPhone')).not.toBeInTheDocument()

    await user.type(input, 'abcd-2345')
    await user.click(screen.getByRole('button', { name: 'Confirm' }))

    await waitFor(() =>
      expect(deviceKeyApi.confirmDeviceKey).toHaveBeenCalledWith('dk_pending', 'abcd-2345')
    )
  })

  it('shows nothing until a phone has enrolled', async () => {
    deviceKeyApi.listDeviceKeys.mockResolvedValue([])
    const { container } = renderCard()

    await waitFor(() => expect(deviceKeyApi.listDeviceKeys).toHaveBeenCalled())
    expect(container).toBeEmptyDOMElement()
  })

  it('removes a phone', async () => {
    deviceKeyApi.deleteDeviceKey.mockResolvedValue({ status: 'deleted' })
    const user = userEvent.setup()
    renderCard()

    await screen.findByText('Work iPhone')
    const removeButtons = screen.getAllByRole('button', { name: 'Remove' })
    await user.click(removeButtons[1])

    await waitFor(() => expect(deviceKeyApi.deleteDeviceKey).toHaveBeenCalledWith('dk_confirmed'))
  })
})
