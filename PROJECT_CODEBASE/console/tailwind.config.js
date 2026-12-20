/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'Roboto', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      colors: {
        canvas: '#F8FAFC',
        sidebar: '#F1F5F9',
        navy: {
          DEFAULT: '#1E3A5F',
          hover: '#162C49',
          editorial: '#1E293B',
          editorialEnd: '#243B53',
        },
        brand: {
          blue: '#1D4ED8',
          blueHover: '#1E40AF',
          navActive: '#E0ECFF',
        },
      },
      borderRadius: {
        card: '10px',
      },
      boxShadow: {
        card: '0 1px 2px rgba(15, 23, 42, 0.04)',
      },
    },
  },
  plugins: [],
};
