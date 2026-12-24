/** Text as a search compares it: no case, no accents, so "cai dat" finds "Cài đặt". */
export const fold = (s: string): string =>
  s.normalize('NFD').replace(/\p{Mn}/gu, '').replace(/[đĐ]/g, 'd').toLowerCase()
