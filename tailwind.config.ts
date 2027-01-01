import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        sev: {
          det: "#FF5D6C",
          warn: "#F5B544",
          info: "#67B7FF",
          ok: "#5BD68A",
        },
        accent: "#9DB7FF",
      },
      fontFamily: {
        sans: [
          "-apple-system",
          "BlinkMacSystemFont",
          "SF Pro Display",
          "SF Pro Text",
          "Segoe UI Variable Display",
          "Segoe UI",
          "Inter",
          "Roboto",
          "Helvetica Neue",
          "sans-serif",
        ],
        mono: ["SF Mono", "ui-monospace", "Cascadia Mono", "Consolas", "Menlo", "monospace"],
      },
      borderRadius: {
        xl: "14px",
        "2xl": "18px",
        "3xl": "24px",
      },
      boxShadow: {
        glass: "0 1px 0 rgba(255,255,255,0.05) inset, 0 20px 50px -24px rgba(0,0,0,0.7)",
        lift: "0 18px 40px -18px rgba(0,0,0,0.65)",
      },
      letterSpacing: {
        tightest: "-0.03em",
      },
    },
  },
  plugins: [],
} satisfies Config;
