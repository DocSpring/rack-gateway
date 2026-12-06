import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'

interface AuditStatsCardsProps {
  totalCount: number
  successfulEvents: number
  totalEvents: number
  failedEvents: number
  deniedEvents: number
  averageResponseTimeMs: number
}

export function AuditStatsCards({
  totalCount,
  successfulEvents,
  totalEvents,
  failedEvents,
  deniedEvents,
  averageResponseTimeMs,
}: AuditStatsCardsProps) {
  const successRate = totalEvents > 0 ? Math.round((successfulEvents / totalEvents) * 100) : 0
  const failedAndDenied = failedEvents + deniedEvents

  return (
    <div className="mb-6 grid gap-6 md:grid-cols-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-muted-foreground text-sm font-medium">Total Logs</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-2xl font-bold">{totalCount}</div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-muted-foreground text-sm font-medium">Success Rate</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-2xl font-bold text-green-600">{successRate}%</div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-muted-foreground text-sm font-medium">Failed/Denied</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-2xl font-bold text-red-600">{failedAndDenied}</div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-muted-foreground text-sm font-medium">
            Avg Response Time
          </CardTitle>
        </CardHeader>
        <CardContent>
          {/* It varies from run to run, so the screenshot tests (e2e/screenshots) mask it. */}
          <div className="text-2xl font-bold" data-screenshot-mask>
            {averageResponseTimeMs}ms
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
