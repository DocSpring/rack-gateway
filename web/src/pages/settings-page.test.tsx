import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { SettingsSetting } from '@/api/schemas'
import { HttpClientProvider } from '@/contexts/http-client-context'
import { StepUpProvider } from '@/contexts/step-up-context'
import { api } from '@/lib/api'
import { SettingsPage } from './settings-page'

vi.mock('@/lib/api', () => ({
  api: {
    get: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
  },
}))

// Mock useAuth
const mockUseAuth = vi.fn()
vi.mock('@/contexts/auth-context', () => ({
  useAuth: () => mockUseAuth(),
  AuthProvider: ({ children }: { children: React.ReactNode }) => children,
}))

const mockAuthUser = {
  email: 'admin@example.com',
  name: 'Admin User',
  roles: ['admin'],
  mfa_enrolled: true,
  mfa_required: false,
}

function renderSettingsPage(user = mockAuthUser) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  })

  mockUseAuth.mockReturnValue({
    user,
    isAuthenticated: true,
    login: vi.fn(),
    logout: vi.fn(),
  })

  return render(
    <QueryClientProvider client={queryClient}>
      <HttpClientProvider>
        <StepUpProvider>
          <SettingsPage />
        </StepUpProvider>
      </HttpClientProvider>
    </QueryClientProvider>
  )
}

describe('SettingsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  describe('Loading global settings', () => {
    it('displays settings from database', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: false,
          source: 'db',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 60,
          source: 'db',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 15,
          source: 'db',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: true,
          source: 'db',
        } as SettingsSetting,
      })

      renderSettingsPage()

      await waitFor(() => {
        expect(screen.getByLabelText(/require mfa for all users/iu)).not.toBeChecked()
      })

      expect(screen.getByLabelText(/trusted device ttl/iu)).toHaveValue(60)
      expect(screen.getByLabelText(/step-up window/iu)).toHaveValue(15)
      expect(screen.getByLabelText(/allow destructive actions/iu)).toBeChecked()

      // Should show Clear buttons since all settings are from DB
      const clearButtons = screen.getAllByRole('button', { name: /clear/iu })
      expect(clearButtons.length).toBeGreaterThan(0)
    })

    it('displays settings from environment variables with source indicator', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'env',
          env_var: 'RGW_SETTING_MFA_REQUIRE_ALL_USERS',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      })

      renderSettingsPage()

      await waitFor(() => {
        expect(screen.getByText(/from env/iu)).toBeInTheDocument()
      })

      // Should show "default" for default values
      const defaults = screen.getAllByText(/\(default\)/iu)
      expect(defaults).toHaveLength(3) // trusted device TTL, step-up window, and allow destructive
    })

    it('displays default values when no settings in db or env', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'default',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      })

      renderSettingsPage()

      await waitFor(() => {
        expect(screen.getByLabelText(/require mfa for all users/iu)).toBeChecked() // default is true
      })

      expect(screen.getByLabelText(/trusted device ttl/iu)).toHaveValue(30) // default
      expect(screen.getByLabelText(/step-up window/iu)).toHaveValue(10) // default
      expect(screen.getByLabelText(/allow destructive actions/iu)).not.toBeChecked() // default is false

      // Should NOT show Clear buttons since nothing is in DB
      const clearButtons = screen.queryAllByRole('button', { name: /clear/iu })
      expect(clearButtons).toHaveLength(0)
    })
  })

  describe('Updating settings', () => {
    it('shows Save and Cancel buttons when value changes', async () => {
      const mockData = {
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'default',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      }

      vi.mocked(api.get).mockResolvedValue(mockData)

      renderSettingsPage()

      // Wait for data to load by checking the value is set correctly
      await waitFor(() => {
        expect(screen.getByLabelText(/allow destructive actions/iu)).not.toBeChecked()
      })

      // Initially no Save/Cancel buttons
      expect(screen.queryByRole('button', { name: /save/iu })).not.toBeInTheDocument()
      expect(screen.queryByRole('button', { name: /cancel/iu })).not.toBeInTheDocument()

      // Check the checkbox - use fireEvent to bypass disabled state in tests
      const checkbox = screen.getByLabelText(/allow destructive actions/iu)
      fireEvent.click(checkbox)

      // Save and Cancel buttons should appear
      await waitFor(() => {
        expect(screen.getByRole('button', { name: /save/iu })).toBeInTheDocument()
        expect(screen.getByRole('button', { name: /cancel/iu })).toBeInTheDocument()
      })
    })

    it('updates setting when Save is clicked', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'default',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      })

      vi.mocked(api.put).mockResolvedValue({
        key: 'allow_destructive_actions',
        value: true,
        source: 'db',
      } as SettingsSetting)

      renderSettingsPage()

      // Wait for data to load by checking value
      await waitFor(() => {
        expect(screen.getByLabelText(/allow destructive actions/iu)).not.toBeChecked()
      })

      const checkbox = screen.getByLabelText(/allow destructive actions/iu)
      fireEvent.click(checkbox)

      // Click Save button
      const saveButton = await screen.findByRole('button', { name: /save/iu })
      fireEvent.click(saveButton)

      await waitFor(() => {
        expect(api.put).toHaveBeenCalledWith('/api/v1/settings/allow-destructive-actions', {
          allow_destructive_actions: true,
        })
      })
    })

    it('saves the different approver requirement for deploy approvals', async () => {
      vi.mocked(api.get).mockResolvedValue({
        deploy_approval_require_different_approver: {
          key: 'deploy_approval_require_different_approver',
          value: false,
          source: 'default',
          env_var: 'RGW_SETTING_DEPLOY_APPROVAL_REQUIRE_DIFFERENT_APPROVER',
        } as SettingsSetting,
      })
      vi.mocked(api.put).mockResolvedValue({})

      renderSettingsPage()

      const checkbox = await screen.findByLabelText(/require a different approver/iu)
      await waitFor(() => expect(checkbox).not.toBeChecked())
      fireEvent.click(checkbox)
      fireEvent.click(await screen.findByRole('button', { name: /save/iu }))

      await waitFor(() => {
        expect(api.put).toHaveBeenCalledWith('/api/v1/settings/deploy-approvals', {
          deploy_approval_require_different_approver: true,
        })
      })
    })

    it('saves automatic approval for deploy approvals, and locks it when an env var sets it', async () => {
      vi.mocked(api.get).mockResolvedValue({
        deploy_approval_auto_approve: {
          key: 'deploy_approval_auto_approve',
          value: false,
          source: 'default',
          env_var: 'RGW_SETTING_DEPLOY_APPROVAL_AUTO_APPROVE',
        } as SettingsSetting,
      })
      vi.mocked(api.put).mockResolvedValue({})

      const { unmount } = renderSettingsPage()

      const checkbox = await screen.findByLabelText(/approve requests automatically/iu)
      await waitFor(() => expect(checkbox).not.toBeChecked())
      fireEvent.click(checkbox)
      fireEvent.click(await screen.findByRole('button', { name: /save/iu }))

      await waitFor(() => {
        expect(api.put).toHaveBeenCalledWith('/api/v1/settings/deploy-approvals', {
          deploy_approval_auto_approve: true,
        })
      })
      unmount()

      vi.mocked(api.get).mockResolvedValue({
        deploy_approval_auto_approve: {
          key: 'deploy_approval_auto_approve',
          value: true,
          source: 'env',
          env_var: 'RGW_SETTING_DEPLOY_APPROVAL_AUTO_APPROVE',
        } as SettingsSetting,
      })
      renderSettingsPage()
      const locked = await screen.findByLabelText(/approve requests automatically/iu)
      await waitFor(() => expect(locked).toBeChecked())
      expect(locked).toBeDisabled()
    })

    // The gateway-wide require_command_justification is its own group: it saves to its own endpoint, and Clear
    // deletes its stored value.
    it('saves and clears the gateway-wide justification requirement', async () => {
      vi.mocked(api.get).mockResolvedValue({
        require_command_justification: {
          key: 'require_command_justification',
          value: false,
          source: 'db',
          env_var: 'RGW_SETTING_REQUIRE_COMMAND_JUSTIFICATION',
        } as SettingsSetting,
      })
      vi.mocked(api.put).mockResolvedValue({})
      vi.mocked(api.delete).mockResolvedValue({})

      renderSettingsPage()

      const checkbox = await screen.findByLabelText(/require a justification for every command/iu)
      await waitFor(() => expect(checkbox).not.toBeChecked())
      fireEvent.click(checkbox)
      fireEvent.click(await screen.findByRole('button', { name: /save/iu }))
      await waitFor(() => {
        expect(api.put).toHaveBeenCalledWith('/api/v1/settings/require-command-justification', {
          require_command_justification: true,
        })
      })

      fireEvent.click(screen.getByRole('button', { name: /clear/iu }))
      await waitFor(() => {
        expect(api.delete).toHaveBeenCalledWith(
          '/api/v1/settings/require-command-justification?key=require_command_justification'
        )
      })
    })

    it('discards changes when Cancel is clicked', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'default',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      })

      renderSettingsPage()

      // Wait for data to load by checking value
      await waitFor(() => {
        expect(screen.getByLabelText(/allow destructive actions/iu)).not.toBeChecked()
      })

      const checkbox = screen.getByLabelText(/allow destructive actions/iu)

      // Check the checkbox
      fireEvent.click(checkbox)
      expect(checkbox).toBeChecked()

      // Click Cancel button
      const cancelButton = await screen.findByRole('button', {
        name: /cancel/iu,
      })
      fireEvent.click(cancelButton)

      // Checkbox should be unchecked again
      await waitFor(() => {
        expect(checkbox).not.toBeChecked()
      })

      // Save/Cancel buttons should disappear
      expect(screen.queryByRole('button', { name: /save/iu })).not.toBeInTheDocument()
      expect(screen.queryByRole('button', { name: /cancel/iu })).not.toBeInTheDocument()
    })

    it('updates multiple MFA settings at once', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'default',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      })

      vi.mocked(api.put).mockResolvedValue({})

      renderSettingsPage()

      // Wait for data to load by checking values
      await waitFor(() => {
        expect(screen.getByLabelText(/trusted device ttl/iu)).toHaveValue(30)
      })

      const ttlInput = screen.getByLabelText(/trusted device ttl/iu) as HTMLInputElement
      fireEvent.change(ttlInput, { target: { value: '60' } })

      const windowInput = screen.getByLabelText(/step-up window/iu) as HTMLInputElement
      fireEvent.change(windowInput, { target: { value: '15' } })

      // Wait for Save button to appear after changes
      // The Save button should appear in the document after we make changes
      const saveButtons = await screen.findAllByRole('button', {
        name: /save/iu,
      })
      // Should be Save button in MFA card (only one since we didn't change Destructive Actions)
      expect(saveButtons.length).toBe(1)
      fireEvent.click(saveButtons[0])

      await waitFor(() => {
        expect(api.put).toHaveBeenCalledWith('/api/v1/settings/mfa-configuration', {
          mfa_trusted_device_ttl_days: 60,
          mfa_step_up_window_minutes: 15,
        })
      })
    })

    it('handles API errors gracefully', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'default',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      })

      vi.mocked(api.put).mockRejectedValue(new Error('Network error'))

      renderSettingsPage()

      // Wait for data to load by checking value
      await waitFor(() => {
        expect(screen.getByLabelText(/allow destructive actions/iu)).not.toBeChecked()
      })

      const checkbox = screen.getByLabelText(/allow destructive actions/iu)
      fireEvent.click(checkbox)

      const saveButton = await screen.findByRole('button', { name: /save/iu })
      fireEvent.click(saveButton)

      // Should show error toast (we don't test toast here, just verify API was called)
      await waitFor(() => {
        expect(api.put).toHaveBeenCalled()
      })
    })
  })

  describe('Clearing settings', () => {
    it('clears DB setting and reverts to default', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: false,
          source: 'db',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 60,
          source: 'db',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 15,
          source: 'db',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: true,
          source: 'db',
        } as SettingsSetting,
      })

      vi.mocked(api.delete).mockResolvedValue({})

      renderSettingsPage()

      // Wait for data to load and Clear buttons to appear
      const clearButtons = await screen.findAllByRole('button', {
        name: /clear/iu,
      })
      expect(clearButtons.length).toBe(2) // MFA card + Destructive card

      // Click one of the Clear buttons (doesn't matter which for this test)
      // Let's click the first one
      fireEvent.click(clearButtons[0])

      await waitFor(() => {
        // Check that api.delete was called with the grouped endpoint for MFA settings
        expect(api.delete).toHaveBeenCalledWith(
          '/api/v1/settings/mfa-configuration?key=mfa_require_all_users&key=mfa_trusted_device_ttl_days&key=mfa_step_up_window_minutes'
        )
      })
    })
  })

  describe('Disabled state', () => {
    it('disables inputs when user is not admin', async () => {
      vi.mocked(api.get).mockResolvedValue({
        mfa_require_all_users: {
          key: 'mfa_require_all_users',
          value: true,
          source: 'default',
        } as SettingsSetting,
        mfa_trusted_device_ttl_days: {
          key: 'mfa_trusted_device_ttl_days',
          value: 30,
          source: 'default',
        } as SettingsSetting,
        mfa_step_up_window_minutes: {
          key: 'mfa_step_up_window_minutes',
          value: 10,
          source: 'default',
        } as SettingsSetting,
        allow_destructive_actions: {
          key: 'allow_destructive_actions',
          value: false,
          source: 'default',
        } as SettingsSetting,
      })

      const nonAdminUser = {
        ...mockAuthUser,
        roles: ['deployer'],
      }

      renderSettingsPage(nonAdminUser)

      await waitFor(() => {
        const checkboxes = screen.getAllByRole('checkbox')
        for (const checkbox of checkboxes) {
          expect(checkbox).toBeDisabled()
        }

        const numberInputs = screen.getAllByRole('spinbutton')
        for (const input of numberInputs) {
          expect(input).toBeDisabled()
        }
      })
    })
  })
})
