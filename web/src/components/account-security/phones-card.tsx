import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Smartphone } from 'lucide-react'
import { TimeAgo } from '@/components/time-ago'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { toast } from '@/components/ui/use-toast'
import { useMutation } from '@/hooks/use-mutation'
import type { DeviceKey } from '@/lib/device-keys-api'
import { deleteDeviceKey, listDeviceKeys } from '@/lib/device-keys-api'
import { QUERY_KEYS } from '@/lib/query-keys'

const PLATFORM_LABELS: Record<string, string> = { ios: 'iPhone', android: 'Android' }

/**
 * The phones that can approve and reject deploys. The app adds its phone's key right after signing in, which verifies
 * one of the person's MFA factors.
 */
export function PhonesCard() {
  const queryClient = useQueryClient()
  const { data: keys = [] } = useQuery({
    queryKey: QUERY_KEYS.DEVICE_KEYS,
    queryFn: listDeviceKeys,
  })
  const refresh = () => queryClient.invalidateQueries({ queryKey: QUERY_KEYS.DEVICE_KEYS })

  const removeMutation = useMutation({
    mutationFn: (key: DeviceKey) => deleteDeviceKey(key.id ?? ''),
    onSuccess: async () => {
      toast.success('Phone removed')
      await refresh()
    },
  })

  // Hidden until a phone has enrolled: the card only manages phones that the app added.
  if (keys.length === 0) {
    return null
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Phones</CardTitle>
        <CardDescription>
          Phones with the Rack Gateway app approve and reject deploys with Face ID or a fingerprint.
          They do nothing else. Sign in on the app to add one.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <ul className="divide-y">
          {keys.map((key) => (
            <li className="flex flex-wrap items-center gap-3 py-3" key={key.id}>
              <Smartphone className="text-muted-foreground size-4" />
              <div className="min-w-[160px] flex-1">
                <div className="font-medium">{key.label}</div>
                <div className="text-muted-foreground text-xs">
                  {PLATFORM_LABELS[key.platform ?? ''] ?? key.platform}
                  {' · last used '}
                  <TimeAgo date={key.last_used_at ?? null} />
                </div>
              </div>
              <Button
                disabled={removeMutation.isPending}
                onClick={() => removeMutation.mutate(key)}
                variant="destructive"
              >
                Remove
              </Button>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}
