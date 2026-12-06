import { Copy } from 'lucide-react'
import type { SettingsSetting } from '@/api/schemas'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { toast } from '@/components/ui/use-toast'

// isSetByEnv reports a setting its environment variable defines. The deployment config pins it, so it can't be
// changed here.
export function isSetByEnv(setting: SettingsSetting | undefined): boolean {
  return setting?.source === 'env'
}

// hasStoredValue reports a value saved in the database, which Clear removes. That includes a stored value an
// environment variable overrides: it has no effect, but would apply again if the variable were removed.
export function hasStoredValue(setting: SettingsSetting | undefined): boolean {
  return setting?.source === 'db' || setting?.stored_value_ignored === true
}

export function SourceIndicator({ setting }: { setting: SettingsSetting | undefined }) {
  if (!setting) {
    return null
  }

  const handleCopyEnvVar = () => {
    if (setting.env_var) {
      navigator.clipboard.writeText(setting.env_var)
      // Replace underscores with zero-width space + underscore to allow wrapping
      const wrappableEnvVar = setting.env_var.replace(/_/gu, '\u200B_')
      toast.success(`Copied ${wrappableEnvVar} to clipboard`)
    }
  }

  // Always show copy icon when env_var is available
  if (setting.env_var) {
    let label = ''
    let tooltipText = ''

    if (setting.source === 'env') {
      label = setting.stored_value_ignored
        ? '(from env var, read-only; a stored value is ignored)'
        : '(from env var, read-only)'
      tooltipText = `Set by ${setting.env_var} in the deployment config; change it there - click to copy`
    } else if (setting.source === 'default') {
      label = '(default)'
      tooltipText = `Set ${setting.env_var} in the deployment config to pin it - click to copy`
    } else if (setting.source === 'global_default') {
      label = '(global default)'
      tooltipText = `Using global default - set ${setting.env_var} to override`
    } else if (setting.source === 'db') {
      label = '(database)'
      tooltipText = `Set ${setting.env_var} in the deployment config to pin it - click to copy`
    }

    return (
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              className="text-muted-foreground hover:text-foreground inline-flex items-center gap-1 text-xs"
              onClick={handleCopyEnvVar}
              type="button"
            >
              {label}
              <Copy className="size-3" />
            </button>
          </TooltipTrigger>
          <TooltipContent>
            <p>{tooltipText}</p>
          </TooltipContent>
        </Tooltip>
      </TooltipProvider>
    )
  }

  // Fallback for when there's no env_var (shouldn't happen)
  if (setting.source === 'default') {
    return <span className="text-muted-foreground text-xs">(default)</span>
  }

  if (setting.source === 'global_default') {
    return <span className="text-muted-foreground text-xs">(global default)</span>
  }

  return null
}

// getSettingValue is the setting's value, or defaultValue when it has none. The gateway sends a setting that isn't
// configured (no repository yet) as null.
export function getSettingValue<T>(setting: SettingsSetting | undefined, defaultValue: T): T {
  if (!setting || setting.value === undefined || setting.value === null) {
    return defaultValue
  }
  return setting.value as T
}
