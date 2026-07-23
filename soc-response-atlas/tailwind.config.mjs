/** @type {import('tailwindcss').Config} */
export default {
  content: ["./src/**/*.{astro,html,js,jsx,md,mdx,svelte,ts,tsx,vue}"],
  theme: {
    extend: {
      colors: {
        ink: "#0b1220",
        panel: "#111a2e",
        line: "#1f2c47",
        cyan: "#4fd1c5",
        amber: "#f0b429",
        violet: "#8b7cf6",
      },
      fontFamily: {
        display: ["Iowan Old Style", "Georgia", "serif"],
        mono: ["JetBrains Mono", "Menlo", "monospace"],
      },
    },
  },
  plugins: [],
};
