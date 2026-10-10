/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#0a0f1c", 900: "#0f1626", 850: "#131c2f", 800: "#18233a", 700: "#243250", 600: "#33446a" },
        ok: "#22c55e", warn: "#f59e0b", crit: "#ef4444", accent: "#38bdf8",
      },
      fontFamily: { mono: ["ui-monospace", "SFMono-Regular", "Consolas", "monospace"] },
    },
  },
  plugins: [],
};
