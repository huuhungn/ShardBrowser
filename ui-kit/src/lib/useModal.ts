import { useEffect, useRef, useState } from 'react'

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

/** Open dialogs, oldest first: only the last one answers the keyboard. */
const stack: object[] = []

/**
 * What every dialog of the kit shares: enter/leave transition, Escape, scroll
 * lock, and keyboard focus that moves in, stays in and returns to the opener.
 */
export function useModal(open: boolean, onClose: () => void) {
  const [mounted, setMounted] = useState(false)
  const [render, setRender] = useState(false)
  const [visible, setVisible] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const opener = useRef<Element | null>(null)
  const close = useRef(onClose)

  useEffect(() => setMounted(true), [])
  useEffect(() => {
    close.current = onClose
  }, [onClose])

  useEffect(() => {
    if (open) {
      // Read before the dialog renders: a field in it may take the focus at once.
      opener.current = document.activeElement
      setRender(true)
      requestAnimationFrame(() => requestAnimationFrame(() => setVisible(true)))
    } else {
      setVisible(false)
      // transitionend is not guaranteed (reduced motion, an already-transparent
      // backdrop, a background tab). Without this fallback the closed dialog
      // stays mounted and keeps its role/name in the accessibility tree.
      const t = setTimeout(() => setRender(false), 250)
      return () => clearTimeout(t)
    }
  }, [open])

  useEffect(() => {
    document.body.style.overflow = open ? 'hidden' : ''
    return () => {
      document.body.style.overflow = ''
    }
  }, [open])

  const shown = open && mounted && render
  useEffect(() => {
    if (!shown) return
    const me = {}
    stack.push(me)
    const dialog = ref.current
    if (dialog && !dialog.contains(document.activeElement)) dialog.focus({ preventScroll: true })

    const onKey = (e: KeyboardEvent) => {
      if (stack[stack.length - 1] !== me) return
      if (e.key === 'Escape' && !e.defaultPrevented) close.current()
      if (e.key !== 'Tab' || !dialog) return
      const items = [...dialog.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.getClientRects().length > 0)
      const first = items[0]
      const last = items[items.length - 1]
      const at = document.activeElement
      const outside = at === dialog || !dialog.contains(at)
      if (!first) e.preventDefault()
      else if (e.shiftKey && (at === first || outside)) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && (at === last || outside)) {
        e.preventDefault()
        first.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('keydown', onKey)
      stack.splice(stack.indexOf(me), 1)
      const at = document.activeElement
      // Something else may have taken the focus on purpose while this closed.
      if (opener.current instanceof HTMLElement && (at === document.body || dialog?.contains(at))) {
        opener.current.focus({ preventScroll: true })
      }
    }
  }, [shown])

  return { ref, rendered: mounted && render, visible, onLeft: () => { if (!open) setRender(false) } }
}
