import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useCallback, useEffect } from 'react'
import type { AuditLogRecord } from '@/components/audit-logs-pane'
import { AuditLogsPane } from '@/components/audit-logs-pane'
import { useCan } from '@/hooks/use-can'
import { api } from '@/lib/api'
import { apiPath } from '@/lib/api-path'
import { downloadAuditLogsCsv } from '@/lib/audit-export'
import { PERMISSIONS } from '@/lib/permissions'
import { AuditFilterPanel } from '@/pages/audit/filter-panel'
import { useAuditMetrics } from '@/pages/audit/metrics'
import { AuditStatsCards } from '@/pages/audit/stats-cards'
import { useAuditSearchParams } from '@/pages/audit/use-audit-search-params'
import { useLinkedAuditEntry } from '@/pages/audit/use-linked-entry'
import { createAuditQueryParams } from '@/pages/audit/utils'
import { AuditVerificationCard } from '@/pages/audit/verification-status'

// A user's own activity is read through /users/:email/audit-logs, which every user may call for
// themselves; the full log (and CSV export) needs gateway:audit_log:read.
function auditLogsPath(userEmail: string): string {
  return userEmail ? apiPath`/api/v1/users/${userEmail}/audit-logs` : '/api/v1/audit-logs'
}

interface AuditPageProps {
  userId?: string
  userEmail?: string
  // The gateway-wide log also shows the latest scheduled verification of the audit chain, to
  // users who can read the whole log.
  showVerification?: boolean
}

export function AuditPage({ userId, userEmail, showVerification = false }: AuditPageProps = {}) {
  const can = useCan()
  const canExport = can(PERMISSIONS.auditLogRead)
  // Use the new custom hook for search parameters and persistence
  const {
    searchTerm,
    setSearchTerm,
    debouncedSearch,
    actionTypeFilter,
    setActionTypeFilter,
    statusFilter,
    setStatusFilter,
    resourceTypeFilter,
    setResourceTypeFilter,
    dateRange,
    setDateRange,
    perPage,
    setPerPage,
    page,
    setPage,
    customStart,
    customEnd,
    customStartISO,
    customEndISO,
    effectiveUserId,
    resolvedUserEmail,
    handleCustomStartChange,
    handleCustomEndChange,
  } = useAuditSearchParams(userId, userEmail)
  const linkedEntry = useLinkedAuditEntry(canExport && !userId && !userEmail)

  // Fetch audit logs
  const { data, error, isError, isLoading, refetch } = useQuery<
    { logs: AuditLogRecord[]; total: number; page: number; limit: number },
    Error
  >({
    queryKey: [
      'audit-logs',
      actionTypeFilter,
      statusFilter,
      resourceTypeFilter,
      dateRange,
      debouncedSearch,
      effectiveUserId || '',
      resolvedUserEmail,
      page,
      perPage,
      customStartISO || '',
      customEndISO || '',
    ],
    queryFn: () => {
      const params = createAuditQueryParams({
        actionType: actionTypeFilter,
        status: statusFilter,
        resourceType: resourceTypeFilter,
        range: dateRange,
        customStart: customStartISO,
        customEnd: customEndISO,
        search: debouncedSearch,
        userId: effectiveUserId,
        userEmail: resolvedUserEmail,
        page,
        limit: perPage,
        includeDefaultRange: true,
        includeDefaultPagination: true,
      })

      return api.get<{
        logs: AuditLogRecord[]
        total: number
        page: number
        limit: number
      }>(`${auditLogsPath(resolvedUserEmail)}?${params}`)
    },
    placeholderData: keepPreviousData,
    refetchOnMount: 'always',
    refetchOnWindowFocus: true,
    staleTime: 0,
  })

  const logs: AuditLogRecord[] = data?.logs ?? []
  const totalCount = data?.total ?? logs.length

  const { stats, pagination } = useAuditMetrics({
    logs,
    perPage,
    totalCount,
    page,
  })
  const { totalPages, currentPage, firstRowIndex, lastRowIndex } = pagination
  const {
    total: totalEvents,
    success: successEvents,
    failed: failedEvents,
    denied: deniedEvents,
    avgResponseTime,
  } = stats

  useEffect(() => {
    if (!data) {
      return
    }

    if (page > totalPages) {
      setPage(totalPages)
    }
  }, [data, page, totalPages, setPage])

  const handleExport = useCallback(() => {
    downloadAuditLogsCsv({
      actionType: actionTypeFilter,
      status: statusFilter,
      resourceType: resourceTypeFilter,
      range: dateRange,
      customStart: customStartISO,
      customEnd: customEndISO,
      search: searchTerm,
      userId: effectiveUserId,
      userEmail: resolvedUserEmail,
      includeDefaultRange: true,
    })
  }, [
    actionTypeFilter,
    customEndISO,
    customStartISO,
    dateRange,
    effectiveUserId,
    resolvedUserEmail,
    searchTerm,
    statusFilter,
    resourceTypeFilter,
  ])

  // Do not unmount the page on loading/error; render inline status instead to preserve input focus

  const titleEmail = resolvedUserEmail || userEmail
  const title = titleEmail ? `Audit Logs: ${titleEmail}` : 'Audit Logs'

  const handleActionTypeChange = useCallback(
    (value: string) => {
      setActionTypeFilter(value)
      setPage(1)
    },
    [setActionTypeFilter, setPage]
  )

  const handleDateRangeChange = useCallback(
    (value: string) => {
      setDateRange(value)
      setPage(1)
    },
    [setDateRange, setPage]
  )

  const handlePerPageChange = useCallback(
    (value: number) => {
      setPerPage(value)
      setPage(1)
    },
    [setPerPage, setPage]
  )

  const handleResourceTypeChange = useCallback(
    (value: string) => {
      setResourceTypeFilter(value)
      setPage(1)
    },
    [setResourceTypeFilter, setPage]
  )

  const handleStatusChange = useCallback(
    (value: string) => {
      setStatusFilter(value)
      setPage(1)
    },
    [setStatusFilter, setPage]
  )

  const handleNextPage = useCallback(() => {
    setPage((p) => Math.min(totalPages, p + 1))
  }, [totalPages, setPage])

  const handlePreviousPage = useCallback(() => {
    setPage((p) => Math.max(1, p - 1))
  }, [setPage])

  return (
    <div className="p-8">
      <div className="mb-8">
        <h1 className="text-3xl font-bold">{title}</h1>
        <p className="text-muted-foreground mt-2">
          Monitor all gateway activity and access patterns
        </p>
      </div>

      {showVerification && canExport && <AuditVerificationCard />}

      <AuditStatsCards
        averageResponseTimeMs={avgResponseTime}
        deniedEvents={deniedEvents}
        failedEvents={failedEvents}
        successfulEvents={successEvents}
        totalCount={totalCount}
        totalEvents={totalEvents}
      />

      <AuditFilterPanel
        actionType={actionTypeFilter}
        customEnd={customEnd}
        customStart={customStart}
        dateRange={dateRange}
        disableExport={logs.length === 0 || !canExport}
        disableRefresh={isLoading}
        isCustomRange={dateRange === 'custom'}
        onActionTypeChange={handleActionTypeChange}
        onCustomEndChange={handleCustomEndChange}
        onCustomStartChange={handleCustomStartChange}
        onDateRangeChange={handleDateRangeChange}
        onExport={handleExport}
        onPerPageChange={handlePerPageChange}
        onRefresh={() => refetch()}
        onResourceTypeChange={handleResourceTypeChange}
        onSearchChange={setSearchTerm}
        onStatusChange={handleStatusChange}
        perPage={perPage}
        resourceType={resourceTypeFilter}
        searchTerm={searchTerm}
        status={statusFilter}
      />

      <AuditLogsPane
        currentPage={currentPage}
        disableNext={currentPage >= totalPages}
        disablePrevious={currentPage <= 1}
        error={auditPaneError(isError ? error : null, linkedEntry.error)}
        firstRowIndex={firstRowIndex}
        lastRowIndex={lastRowIndex}
        linkedEntry={linkedEntry.entry}
        loading={Boolean(isLoading && logs.length === 0)}
        logs={logs}
        onDialogClose={linkedEntry.dismiss}
        onNextPage={handleNextPage}
        onPreviousPage={handlePreviousPage}
        title={title}
        totalCount={totalCount}
        totalPages={totalPages}
      />
    </div>
  )
}

// auditPaneError describes a failure to load the audit log, or the entry a link named.
function auditPaneError(listError: Error | null, linkedError: Error | null): string | null {
  if (listError) {
    return `Failed to load audit logs: ${listError.message || 'Unknown error'}`
  }
  if (linkedError) {
    return `Failed to load the linked audit log entry: ${linkedError.message || 'Unknown error'}`
  }
  return null
}

// The gateway-wide audit log.
export function AuditLogPage() {
  return <AuditPage showVerification />
}
