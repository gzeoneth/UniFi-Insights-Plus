/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['UI Sans', 'system-ui', 'sans-serif'],
        mono: ['Fira Code', 'SF Mono', 'Cascadia Code', 'monospace'],
      },
      colors: {
        gray: {
          950: '#0b1019',
          900: '#121a27',
          800: '#253245',
          700: '#394a60',
          500: '#8c9db4',
          400: '#a0aec3',
        },
      },
    },
  },
  plugins: [],
}
