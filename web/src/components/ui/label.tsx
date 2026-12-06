'use client'

import { Root as LabelRoot } from '@radix-ui/react-label'
import type * as React from 'react'

import { cn } from '@/lib/utils'

const labelClassName =
  'text-muted-foreground mb-3 flex items-center text-xs leading-none uppercase group-data-[disabled=true]:pointer-events-none group-data-[disabled=true]:opacity-50 peer-disabled:cursor-not-allowed peer-disabled:opacity-50'

function Label({ className, ...props }: React.ComponentProps<typeof LabelRoot>) {
  return <LabelRoot className={cn(labelClassName, className)} data-slot="label" {...props} />
}

// Names a group of controls, or a value with no control: a <label> must label one form control. Give it an id and
// put aria-labelledby on the group's role="group" element.
function GroupLabel({ className, ...props }: React.ComponentProps<'p'>) {
  return <p className={cn(labelClassName, className)} data-slot="label" {...props} />
}

export { GroupLabel, Label }
