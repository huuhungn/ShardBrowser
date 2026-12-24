/// The 4:3 flags only. The package's stylesheet also pulls in every square one,
/// and Vite would inline the small files into the CSS all windows parse.
const FLAGS = import.meta.glob<string>("/node_modules/flag-icons/flags/4x3/*.svg", {
  eager: true, query: "?url&no-inline", import: "default",
});

/// Flat rectangular country flag; empty input renders nothing.
export function CountryFlag({ cc, height = 17 }: { cc: string; height?: number }) {
  if (!cc || cc.length !== 2 || !/^[a-zA-Z]{2}$/.test(cc)) return null;
  const url = FLAGS["/node_modules/flag-icons/flags/4x3/" + cc.toLowerCase() + ".svg"];
  return (
    <span
      className={`rounded-[3px] shadow-[inset_0_0_0_1px_#00000033] flex-none inline-block bg-cover bg-center`}
      style={{ height, width: Math.round(height * 4 / 3), backgroundImage: url && `url("${url}")` }}
      aria-hidden
    />
  );
}
