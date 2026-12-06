import { Link, Navigate, Outlet, useLocation } from '@tanstack/react-router'
import { LogOut, Menu } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useAuth } from '../contexts/auth-context'
import { redirectToMfaChallenge } from '../lib/mfa-challenge-redirect'
import { cn } from '../lib/utils'
import { CliSetupDialog } from './cli-setup-dialog'
import type { NavigationItem } from './navigation-items'
import { buildNavigationItems } from './navigation-items'
import { ThemeToggle } from './theme-toggle'
import { Button } from './ui/button'
import { Separator } from './ui/separator'

const USER_AUDIT_RE = /\/users\/[^/]+\/audit-logs/u

function isNavigationItemActive(item: NavigationItem, pathname: string): boolean {
  if (!item.href) {
    return false
  }
  if (item.href === '/rack') {
    return pathname === '/rack'
  }
  // "Audit Logs" (/audit-logs) and "My Activity" (/users/<email>/audit-logs)
  if (item.href.endsWith('/audit-logs')) {
    return pathname.startsWith('/audit-logs') || USER_AUDIT_RE.test(pathname)
  }
  if (item.href === '/users') {
    return (
      pathname === '/users' || (pathname.startsWith('/users/') && !USER_AUDIT_RE.test(pathname))
    )
  }
  if (item.href === '/') {
    return pathname === '/'
  }
  return pathname === item.href || pathname.startsWith(`${item.href}/`)
}

function applyMfaEnrollmentRestrictions(nav: NavigationItem[]): NavigationItem[] {
  return nav
    .map((item) => {
      if (item.href === '/account/security') {
        return item
      }
      return { ...item, disabled: true }
    })
    .sort((a, b) => {
      const aIsAccount = a.href === '/account/security'
      const bIsAccount = b.href === '/account/security'
      if (aIsAccount && !bIsAccount) {
        return -1
      }
      if (!aIsAccount && bIsAccount) {
        return 1
      }
      return 0
    })
}

function normalizePathname(locationPathname: string): string {
  const p = locationPathname || ''
  const base = '/web'
  if (p === base) {
    return '/'
  }
  if (p.startsWith(`${base}/`)) {
    const trimmed = p.slice(base.length)
    return trimmed === '' ? '/' : trimmed
  }
  return p || '/'
}

// handleAuthRedirect sends a signed-out user to sign in, then back to the page and query they asked for (such as
// an audit entry a link names).
function handleAuthRedirect(pathname: string): void {
  if (typeof window === 'undefined') {
    return
  }
  const redirectTarget = pathname === '/' ? undefined : `/app${pathname}${window.location.search}`
  window.location.href = redirectTarget
    ? `/app/login?returnTo=${encodeURIComponent(redirectTarget)}`
    : '/app/login'
}

function buildMfaEnrollmentUrl(pathname: string, search?: string): string {
  let redirectTarget = pathname === '/' ? undefined : pathname

  // If we are on the login page, prefer the returnTo param as the redirect target
  if (pathname.endsWith('/login') && search) {
    const params = new URLSearchParams(search)
    const returnTo = params.get('returnTo')
    // Validate that returnTo is a safe relative path and not an external URL or protocol-relative URL
    if (returnTo?.startsWith('/') && !returnTo.startsWith('//') && !returnTo.includes('://')) {
      redirectTarget = returnTo
    }
  }

  return redirectTarget
    ? `/account/security?redirect=${encodeURIComponent(redirectTarget)}`
    : '/account/security'
}

function getRedirectTarget({
  isLoading,
  user,
  pathname,
  search,
  needsMfaEnrollment,
}: {
  isLoading: boolean
  user: ReturnType<typeof useAuth>['user']
  pathname: string
  search: string
  needsMfaEnrollment: boolean
}): string | null | undefined {
  // Redirect to login with returnTo if user is not authenticated
  if (!(isLoading || user) && pathname !== '/login' && !pathname.startsWith('/auth/')) {
    handleAuthRedirect(pathname)
    return null
  }

  // A session that still owes its login MFA can't load page data; Layout sends it to the challenge
  if (user?.mfa_pending) {
    return null
  }

  // Redirect to MFA enrollment if needed
  if (needsMfaEnrollment && pathname !== '/account/security') {
    return buildMfaEnrollmentUrl(pathname, search)
  }

  // Redirect root to appropriate landing page
  if (pathname === '/') {
    return needsMfaEnrollment ? '/account/security' : '/rack'
  }
}

type AuthUser = ReturnType<typeof useAuth>['user']

function UserSection({
  currentUserHref,
  user,
}: {
  currentUserHref: string | null
  user: AuthUser
}) {
  return (
    <div className="mb-3 flex items-center justify-between gap-2">
      {currentUserHref ? (
        <Link
          className="group hover:bg-accent/10 focus-visible:ring-ring focus-visible:ring-offset-background block min-w-0 flex-1 rounded-md py-0.5 transition-colors focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:outline-none"
          to={currentUserHref}
        >
          <p className="truncate text-sm font-medium group-hover:underline">
            {user?.name || 'User'}
          </p>
          <p className="text-muted-foreground truncate text-xs group-hover:underline">
            {user?.email}
          </p>
        </Link>
      ) : (
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium">{user?.name || 'User'}</p>
          <p className="text-muted-foreground truncate text-xs">{user?.email}</p>
        </div>
      )}
      <ThemeToggle />
    </div>
  )
}

// The rack's name, with its host in a tooltip on hover
function RackLabel({ rack }: { rack: NonNullable<AuthUser>['rack'] }) {
  if (!rack) {
    return null
  }
  return (
    <div className="group text-muted-foreground relative mb-1 w-fit text-xs">
      Rack: {rack.alias || rack.name || 'Unknown'}
      <div
        className="border-border bg-popover text-popover-foreground pointer-events-none absolute top-full left-0 z-50 mt-1 hidden w-max max-w-[260px] rounded-md border px-2 py-1 text-[11px] shadow-md group-hover:block"
        role="tooltip"
      >
        {rack.host || 'Unknown host'}
      </div>
    </div>
  )
}

function SidebarFooter({
  currentUserHref,
  logout,
  user,
}: {
  currentUserHref: string | null
  logout: () => Promise<void>
  user: AuthUser
}) {
  return (
    <div className="bg-card relative shrink-0 px-5 pt-3 pb-4">
      <div className="from-card via-card/5 pointer-events-none absolute -top-[43px] left-0 h-[42px] w-full bg-gradient-to-t to-transparent" />
      <UserSection currentUserHref={currentUserHref} user={user} />
      <RackLabel rack={user?.rack} />
      <div className="text-muted-foreground mb-5 text-xs">
        Version:{' '}
        <span data-screenshot-mask>
          v{__APP_VERSION__} ({__COMMIT_HASH__})
        </span>
      </div>
      <Button className="w-full" onClick={logout} size="sm" variant="outline">
        <LogOut className="mr-2 h-4 w-4" />
        Logout
      </Button>
    </div>
  )
}

function NavigationItemComponent({
  item,
  pathname,
  onNavigate,
}: {
  item: NavigationItem
  pathname: string
  onNavigate: () => void
}) {
  const Icon = item.icon
  const isActive = isNavigationItemActive(item, pathname)
  const itemClassName = cn(
    'flex items-center rounded-md px-3 py-2 text-sm font-medium transition-colors',
    isActive
      ? 'bg-accent text-foreground'
      : 'text-muted-foreground hover:bg-accent hover:text-accent-foreground',
    item.disabled && 'pointer-events-none cursor-not-allowed opacity-50'
  )

  if (item.href) {
    if (item.disabled) {
      return (
        <span aria-disabled="true" className={itemClassName} key={item.name}>
          <Icon className="mr-4 h-6 w-6" />
          {item.name}
        </span>
      )
    }
    return (
      <Link
        aria-disabled={item.disabled ? true : undefined}
        className={itemClassName}
        key={item.name}
        onClick={onNavigate}
        tabIndex={item.disabled ? -1 : undefined}
        to={item.href}
      >
        <Icon className="mr-4 h-6 w-6" />
        {item.name}
      </Link>
    )
  }

  return (
    <button
      className={cn(itemClassName, 'w-full', !item.disabled && 'cursor-pointer')}
      disabled={item.disabled}
      key={item.name}
      onClick={() => {
        onNavigate()
        item.onSelect?.()
      }}
      type="button"
    >
      <Icon className="mr-4 h-6 w-6" />
      {item.name}
    </button>
  )
}

export function Layout() {
  const { user, logout, isLoading } = useAuth()
  const location = useLocation()
  const pathname = useMemo(() => normalizePathname(location.pathname), [location.pathname])
  const [showCliDialog, setShowCliDialog] = useState(false)
  // Below the md breakpoint the sidebar is a drawer, opened from the top bar's menu button
  const [menuOpen, setMenuOpen] = useState(false)
  const closeMenu = useCallback(() => setMenuOpen(false), [])
  useEffect(() => {
    if (!menuOpen) {
      return
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMenuOpen(false)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [menuOpen])

  const needsMfaEnrollment = Boolean(user?.mfa_required && !user?.mfa_enrolled)

  const rackAlias = user?.rack?.alias ?? user?.rack?.name ?? 'default'
  const gatewayOrigin = useMemo(() => {
    try {
      return window.location.origin
    } catch {
      return 'https://gateway.example.com'
    }
  }, [])

  const navigation = useMemo<NavigationItem[]>(() => {
    const nav = buildNavigationItems(user, setShowCliDialog)
    return needsMfaEnrollment ? applyMfaEnrollmentRestrictions(nav) : nav
  }, [needsMfaEnrollment, user])

  const mfaPending = Boolean(user?.mfa_pending)
  useEffect(() => {
    if (mfaPending) {
      redirectToMfaChallenge()
    }
  }, [mfaPending])

  const currentUserHref = useMemo(() => {
    if (!user?.email) {
      return null
    }
    return `/users/${encodeURIComponent(user.email)}`
  }, [user?.email])

  const redirectTarget = getRedirectTarget({
    isLoading,
    user,
    pathname,
    search: location.search,
    needsMfaEnrollment,
  })
  if (redirectTarget === null) {
    return null
  }
  if (redirectTarget) {
    return <Navigate replace to={redirectTarget} />
  }

  return (
    <div className="bg-background flex h-screen w-full overflow-hidden">
      {menuOpen ? (
        <button
          aria-label="Close menu"
          className="fixed inset-0 z-30 bg-black/50 md:hidden"
          onClick={closeMenu}
          type="button"
        />
      ) : null}

      {/* Sidebar: always shown from md up; below that, a drawer (invisible while closed, so it's out of the tab order) */}
      <div
        className={cn(
          'bg-card fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r transition-transform md:static md:translate-x-0',
          menuOpen ? 'translate-x-0' : '-translate-x-full max-md:invisible'
        )}
        id="app-sidebar"
      >
        {/* Logo */}
        <div className="flex h-16 shrink-0 items-center px-6">
          <img
            alt=""
            aria-hidden
            className="mr-3 size-7"
            height={32}
            src="/app/logo.svg"
            width={32}
          />
          <h1 className="text-xl font-semibold">Rack Gateway</h1>
        </div>

        <Separator className="shrink-0" />

        {/* Navigation */}
        <nav className="flex-1 overflow-y-auto px-3 py-4">
          {navigation.map((item) => (
            <NavigationItemComponent
              item={item}
              key={item.name}
              onNavigate={closeMenu}
              pathname={pathname}
            />
          ))}
        </nav>

        <Separator className="shrink-0" />

        <SidebarFooter currentUserHref={currentUserHref} logout={logout} user={user} />
      </div>

      {/* Main content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="bg-card flex h-14 shrink-0 items-center gap-3 border-b px-3 md:hidden">
          <Button
            aria-controls="app-sidebar"
            aria-expanded={menuOpen}
            aria-label="Open menu"
            onClick={() => setMenuOpen(true)}
            size="icon"
            variant="ghost"
          >
            <Menu className="h-5 w-5" />
          </Button>
          <img alt="" aria-hidden className="size-6" height={24} src="/app/logo.svg" width={24} />
          <span className="font-semibold">Rack Gateway</span>
        </header>
        <div className="flex-1 overflow-y-auto">
          {needsMfaEnrollment ? (
            <div className="bg-destructive text-destructive-foreground">
              <div className="px-6 py-3 text-sm font-semibold">
                Multi-factor authentication is required before you can access the rest of the app.
                Visit <span className="underline">Account Security</span> to finish setup.
              </div>
            </div>
          ) : null}
          <Outlet />
        </div>
      </div>

      {/* Configure CLI Dialog */}
      <CliSetupDialog
        gatewayOrigin={gatewayOrigin}
        onOpenChange={setShowCliDialog}
        open={showCliDialog}
        rackAlias={rackAlias}
      />
    </div>
  )
}
