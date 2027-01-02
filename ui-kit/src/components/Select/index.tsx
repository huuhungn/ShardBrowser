import { useEffect, useId, useMemo, useRef, useState } from 'react'
import type { KeyboardEvent as ReactKeyboardEvent } from 'react'
import { createPortal } from 'react-dom'
import { cn } from '@/lib/cn'
import { fold } from '@/lib/fold'
import { CheckIcon, ChevronDownIcon, SearchIcon } from '@/lib/icons'

export type SelectOption = {
  label: string
  value: string
  icon?: React.ReactNode
  disabled?: boolean
}

export type SelectProps = {
  options: SelectOption[]
  value?: string
  onChange?: (value: string) => void
  placeholder?: string
  label?: string
  hint?: string
  error?: string
  size?: 'medium' | 'small'
  disabled?: boolean
  /** Show a search field inside the dropdown to filter options by label. */
  isSearchable?: boolean
  /** Placeholder for the search field (when `isSearchable`). */
  searchPlaceholder?: string
  /** Shown when the search matches no option. */
  noResultsLabel?: string
  className?: string
}

type Coords = {
  left: number
  width: number
  top?: number
  bottom?: number
  maxHeight: number
}

const DROPDOWN_MAX = 264

export default function Select({
  options,
  value,
  onChange,
  placeholder = 'Select…',
  label,
  hint,
  error,
  size = 'medium',
  disabled = false,
  isSearchable = false,
  searchPlaceholder = 'Search…',
  noResultsLabel = 'No results',
  className,
}: SelectProps) {
  const [open, setOpen] = useState(false)
  // Which option arrow keys are sitting on. Kept separate from the committed
  // value so Escape can close without changing anything.
  const [activeIndex, setActiveIndex] = useState(-1)
  const [query, setQuery] = useState('')
  const [mounted, setMounted] = useState(false)
  const [coords, setCoords] = useState<Coords | null>(null)

  const triggerRef = useRef<HTMLButtonElement>(null)
  const dropdownRef = useRef<HTMLDivElement>(null)
  const searchRef = useRef<HTMLInputElement>(null)
  const id = useId()
  const hasError = Boolean(error)
  const selected = options.find((o) => o.value === value)

  const filteredOptions = useMemo(() => {
    if (!isSearchable || !query.trim()) return options
    const q = fold(query.trim())
    return options.filter((o) => fold(o.label).includes(q) || fold(o.value).includes(q))
  }, [isSearchable, query, options])

  useEffect(() => setMounted(true), [])

  const computePosition = () => {
    const el = triggerRef.current
    if (!el) return
    const rect = el.getBoundingClientRect()
    const gap = 4
    const spaceBelow = window.innerHeight - rect.bottom
    const spaceAbove = rect.top
    const openUp = spaceBelow < DROPDOWN_MAX && spaceAbove > spaceBelow
    if (openUp) {
      setCoords({
        left: rect.left,
        width: rect.width,
        bottom: window.innerHeight - rect.top + gap,
        maxHeight: Math.min(DROPDOWN_MAX, spaceAbove - gap - 8),
      })
    } else {
      setCoords({
        left: rect.left,
        width: rect.width,
        top: rect.bottom + gap,
        maxHeight: Math.min(DROPDOWN_MAX, spaceBelow - gap - 8),
      })
    }
  }

  const close = () => {
    setOpen(false)
    setQuery('')
  }

  // Position + reposition on scroll/resize, close on outside click / Escape.
  useEffect(() => {
    if (!open) return
    computePosition()
    if (isSearchable) requestAnimationFrame(() => searchRef.current?.focus())

    const reposition = () => computePosition()
    const onPointerDown = (e: MouseEvent) => {
      const t = e.target as Node
      if (triggerRef.current?.contains(t) || dropdownRef.current?.contains(t)) return
      close()
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      // Only the list closes, not the dialog it belongs to.
      e.preventDefault()
      close()
      triggerRef.current?.focus()
    }

    window.addEventListener('scroll', reposition, true)
    window.addEventListener('resize', reposition)
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('scroll', reposition, true)
      window.removeEventListener('resize', reposition)
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [open, isSearchable])

  const dropdown =
    open && mounted && coords
      ? createPortal(
          <div
            ref={dropdownRef}
            style={{
              position: 'fixed',
              left: coords.left,
              width: coords.width,
              top: coords.top,
              bottom: coords.bottom,
              zIndex: 1000,
            }}
            className="flex flex-col overflow-hidden rounded-xl bg-bg-white-0 ring-1 ring-stroke-soft-200 shadow-[var(--shadow-md)]"
          >
            {isSearchable && (
              <div className="flex items-center gap-2 border-b border-stroke-soft-200 px-3">
                <SearchIcon className="size-4 shrink-0 text-text-soft-400" />
                <input
                  ref={searchRef}
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={searchPlaceholder}
                  className="h-9 w-full min-w-0 bg-transparent text-paragraph-sm text-text-strong-950 outline-none placeholder:text-text-soft-400"
                />
              </div>
            )}
            <ul role="listbox" className="overflow-auto p-1.5 scrollbar" style={{ maxHeight: coords.maxHeight }}>
              {filteredOptions.length === 0 ? (
                <li className="px-2.5 py-4 text-center text-paragraph-sm text-text-soft-400">
                  {noResultsLabel}
                </li>
              ) : (
                filteredOptions.map((opt, optIndex) => {
                  const isSelected = opt.value === value
                  const isActive = optIndex === activeIndex
                  return (
                    <li key={opt.value}>
                      <button
                        id={`${id}-option-${optIndex}`}
                        role="option"
                        aria-selected={isSelected}
                        type="button"
                        disabled={opt.disabled}
                        onMouseEnter={() => setActiveIndex(optIndex)}
                        onClick={() => {
                          onChange?.(opt.value)
                          close()
                        }}
                        className={cn(
                          'flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-paragraph-sm text-text-strong-950 transition-colors',
                          'hover:bg-bg-weak-50 disabled:pointer-events-none disabled:text-text-disabled-300',
                          (isSelected || isActive) && 'bg-bg-weak-50',
                        )}
                      >
                        {opt.icon && <span className="flex size-5 shrink-0 items-center justify-center">{opt.icon}</span>}
                        <span className="flex-1 truncate">{opt.label}</span>
                        {isSelected && <CheckIcon className="size-5 shrink-0 text-primary-base" />}
                      </button>
                    </li>
                  )
                })
              )}
            </ul>
          </div>,
          document.body,
        )
      : null


  // Disabled entries are skipped by the keyboard, matching a native select.
  const selectableIndexes = filteredOptions.flatMap((o, i) => (o.disabled ? [] : [i]))
  const moveActive = (delta: number) => {
    if (selectableIndexes.length === 0) return
    const current = selectableIndexes.indexOf(activeIndex)
    const next =
      current < 0
        ? delta > 0
          ? selectableIndexes[0]
          : selectableIndexes[selectableIndexes.length - 1]
        : selectableIndexes[(current + delta + selectableIndexes.length) % selectableIndexes.length]
    setActiveIndex(next)
  }

  useEffect(() => { setActiveIndex(-1) }, [query])

  const onTriggerKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return
    switch (e.key) {
      case 'ArrowDown':
      case 'ArrowUp':
        e.preventDefault()
        if (!open) {
          setOpen(true)
          setActiveIndex(filteredOptions.findIndex((o) => o.value === value && !o.disabled))
        } else {
          moveActive(e.key === 'ArrowDown' ? 1 : -1)
        }
        break
      case 'Enter':
        if (!open) break
        e.preventDefault()
        if (activeIndex >= 0 && !filteredOptions[activeIndex]?.disabled) {
          onChange?.(filteredOptions[activeIndex].value)
        }
        close()
        break
      case ' ':
        // Space opens the list but must not commit: a keyboard user pressing
        // it mid-review would otherwise silently pick whatever is highlighted.
        e.preventDefault()
        if (!open) {
          setOpen(true)
          setActiveIndex(filteredOptions.findIndex((o) => o.value === value && !o.disabled))
        }
        break
      case 'Escape':
        if (!open) break
        e.preventDefault()
        close()
        break
      case 'Home':
      case 'End':
        if (!open) break
        e.preventDefault()
        setActiveIndex(e.key === 'Home' ? selectableIndexes[0] : selectableIndexes[selectableIndexes.length - 1])
        break
    }
  }

  return (
    <div className={cn('flex w-full flex-col gap-1', className)}>
      {label && (
        <label htmlFor={id} className="text-label-sm text-text-strong-950">
          {label}
        </label>
      )}
      <button
        id={id}
        ref={triggerRef}
        type="button"
        disabled={disabled}
        onClick={() => (open ? close() : setOpen(true))}
        onKeyDown={onTriggerKeyDown}
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-invalid={hasError || undefined}
        aria-describedby={hint || error ? `${id}-note` : undefined}
        aria-activedescendant={open && activeIndex >= 0 ? `${id}-option-${activeIndex}` : undefined}
        className={cn(
          'flex w-full items-center justify-between gap-2 rounded-[10px] bg-bg-white-0 text-left ring-1 ring-inset ring-stroke-soft-200 transition-shadow',
          size === 'medium' ? 'h-10 px-3' : 'h-9 px-2.5',
          !disabled && !hasError && 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-base focus-visible:shadow-[var(--ring-primary-focus)]',
          open && !hasError && 'ring-2 ring-primary-base',
          hasError && 'ring-error-base',
          disabled && 'pointer-events-none bg-bg-weak-50 text-text-disabled-300',
        )}
      >
        <span className={cn('flex min-w-0 items-center gap-2 text-paragraph-sm', disabled ? 'text-text-disabled-300' : selected ? 'text-text-strong-950' : 'text-text-soft-400')}>
          {selected?.icon && <span className="flex size-5 shrink-0 items-center justify-center">{selected.icon}</span>}
          <span className="truncate">{selected ? selected.label : placeholder}</span>
        </span>
        <ChevronDownIcon className={cn('size-5 shrink-0 text-text-soft-400 transition-transform', open && 'rotate-180')} />
      </button>

      {dropdown}

      {(hint || error) && (
        <p id={`${id}-note`} className={cn('text-paragraph-xs', hasError ? 'text-error-base' : 'text-text-sub-600')}>
          {error ?? hint}
        </p>
      )}
    </div>
  )
}
