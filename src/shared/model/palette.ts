import { create } from "zustand";

/// Whether the command palette (Ctrl/Cmd+P) is on screen.
export const usePalette = create<{ open: boolean; setOpen: (open: boolean) => void }>((set) => ({
  open: false,
  setOpen: (open) => set({ open }),
}));
