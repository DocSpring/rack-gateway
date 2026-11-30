import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Smartphone } from 'lucide-react'
import { useState } from 'react'
import { TimeAgo } from '@/components/time-ago'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/use-toast'
import { useMutation } from '@/hooks/use-mutation'
import {
  confirmDeviceKey,
  type DeviceKey,
  deleteDeviceKey,
  listDeviceKeys,
} from '@/lib/device-keys-api'
import { QUERY_KEYS } from '@/lib/query-keys'

const PLATFORM_LABELS: Record<string, string> = { ios: 'iPhone', android: 'Android' }

/**
 * The phones that can approve and reject deploys. A phone's key waits here until the person types the code the
 * phone shows, which needs MFA, so only someone holding both the phone and a factor can add one.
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
          They can't do anything else. Sign in on the app, then type the code it shows here.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <ul className="divide-y">
          {keys.map((key) => (
            <li className="flex flex-wrap items-center gap-3 py-3" key={key.id}>
              <Smartphone className="size-4 text-muted-foreground" />
              <div className="min-w-[160px] flex-1">
                <div className="font-medium">{key.label}</div>
                <div className="text-muted-foreground text-xs">
                  {PLATFORM_LABELS[key.platform ?? ''] ?? key.platform}
                  {key.confirmed_at ? (
                    <>
                      {' · last used '}
                      <TimeAgo date={key.last_used_at ?? null} />
                    </>
                  ) : (
                    ' · waiting for its code'
                  )}
                </div>
              </div>
              {key.confirmed_at ? null : <ConfirmPhoneForm onConfirmed={refresh} phone={key} />}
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

function ConfirmPhoneForm({
  phone,
  onConfirmed,
}: {
  phone: DeviceKey
  onConfirmed: () => Promise<void>
}) {
  const [code, setCode] = useState('')
  const confirmMutation = useMutation({
    mutationFn: () => confirmDeviceKey(phone.id ?? '', code),
    onSuccess: async () => {
      toast.success(`${phone.label} can now approve deploys`)
      setCode('')
      await onConfirmed()
    },
  })

  return (
    <form
      className="flex items-center gap-2"
      onSubmit={(event) => {
        event.preventDefault()
        confirmMutation.mutate()
      }}
    >
      <Input
        aria-label={`Code shown on ${phone.label}`}
        autoComplete="off"
        className="w-32 font-mono uppercase"
        onChange={(event) => setCode(event.target.value)}
        placeholder="XXXX-XXXX"
        value={code}
      />
      <Button disabled={confirmMutation.isPending || code.trim() === ''} type="submit">
        Confirm
      </Button>
    </form>
  )
}
