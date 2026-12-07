import type { ReactNode } from 'react'

export function PageLayout({
  title,
  description,
  children,
}: {
  title: string
  description?: string
  children: ReactNode
}) {
  return (
    <div className="p-8">
      <div className="mb-8">
        <h1 className="text-3xl font-bold">{title}</h1>
        {description ? <p className="text-muted-foreground mt-2">{description}</p> : null}
      </div>
      {children}
    </div>
  )
}
