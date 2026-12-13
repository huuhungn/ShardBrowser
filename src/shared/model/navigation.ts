import { create } from "zustand";
import type { Section } from "../types";

/// App-level navigation state (active sidebar section).
type NavState = {
  section: Section;
  /// A spot inside the section to scroll to once it has drawn, e.g. a Settings card.
  anchor: string | null;
  setSection: (section: Section) => void;
  goTo: (section: Section, anchor: string) => void;
  clearAnchor: () => void;
};

export const useNav = create<NavState>((set) => ({
  section: "browsers",
  anchor: null,
  setSection: (section) => set({ section, anchor: null }),
  goTo: (section, anchor) => set({ section, anchor }),
  clearAnchor: () => set({ anchor: null }),
}));
