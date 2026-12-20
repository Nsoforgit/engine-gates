/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: 'class',
  content: ['./public/index.html'],
  future: {
    hoverOnlyWhenSupported: true,
  },
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'sans-serif'],
        display: ['Space Grotesk', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      },
      colors: {
        slate950: '#1f110f',
        slate900: '#2d1917',
        emerald500: '#EDA051',
        emerald: {
          50: '#fdf6ec',
          100: '#fae8d1',
          200: '#f5cfa3',
          300: '#f2b774',
          400: '#EDA051',
          500: '#EDA051',
          600: '#cf8234',
          700: '#a36124',
          800: '#7b4628',
          900: '#663A35',
          950: '#381e1b',
        },
        teal: {
          300: '#f2b774',
          400: '#EDA051',
          500: '#EDA051',
          600: '#663A35',
          700: '#552f2b',
          800: '#442421',
          900: '#361b18',
          950: '#241210',
        },
      },
    },
  },
  plugins: [],
};
