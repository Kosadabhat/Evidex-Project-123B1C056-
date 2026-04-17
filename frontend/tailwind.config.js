/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        primary: {
          300: '#b8ff98',
          400: '#98ff72',
          500: '#7bff53',
          600: '#61de3f',
          DEFAULT: '#7bff53',
          dark: '#3c9a2b',
          light: '#e8ffd9',
        },
        success: {
          light: '#dcfce7',
          DEFAULT: '#22c55e',
          dark: '#166534',
        },
        warning: {
          light: '#fff3cd',
          DEFAULT: '#ffc107',
          dark: '#856404',
        },
        error: {
          light: '#f8d7da',
          DEFAULT: '#dc3545',
          dark: '#721c24',
        },
        report: {
          light: '#d9fdd5',
          DEFAULT: '#65d46e',
        },
        dark: {
          50: '#233025',
          100: '#162119',
          200: '#0d150f',
          300: '#060b07',
        },
      },
      boxShadow: {
        'card': '0 2px 4px rgba(0, 0, 0, 0.05)',
        'card-md': '0 2px 8px rgba(0, 0, 0, 0.1)',
        'card-lg': '0 4px 12px rgba(0, 0, 0, 0.12)',
        'glow': '0 0 20px rgba(123, 255, 83, 0.35)',
        'glow-lg': '0 0 30px rgba(123, 255, 83, 0.45)',
        'primary': '0 4px 8px rgba(123, 255, 83, 0.25)',
        'primary-hover': '0 6px 12px rgba(123, 255, 83, 0.32)',
      },
      backgroundImage: {
        'gradient-dark': 'linear-gradient(135deg, #060b07 0%, #020502 100%)',
      },
    },
  },
  plugins: [],
}
