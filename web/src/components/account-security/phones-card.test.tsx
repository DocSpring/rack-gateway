import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { PhonesCard } from './phones-card'

const { deviceKeyApi } = vi.hoisted(() => ({
  deviceKeyApi: {
    listDeviceKeys: vi.fn(),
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
        id: 'dk_pixel',
        label: 'Pixel',
        platform: 'android',
        created_at: '2026-12-01T00:00:00Z',
      },
      {
        id: 'dk_iphone',
        label: 'Work iPhone',
        platform: 'ios',
        created_at: '2026-11-30T00:00:00Z',
        last_used_at: '2026-11-30T00:05:00Z',
      },
    ])
  })

  it('lists the phones that can approve deploys', async () => {
    renderCard()

    expect(await screen.findByText('Work iPhone')).toBeInTheDocument()
    expect(screen.getByText('Pixel')).toBeInTheDocument()
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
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

    await waitFor(() => expect(deviceKeyApi.deleteDeviceKey).toHaveBeenCalledWith('dk_iphone'))
  })
})
