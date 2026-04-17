# Evidex Frontend

## Run the Frontend

### 1. Open terminal in frontend folder

```bash
cd frontend
```

### 2. Install dependencies

```bash
npm install
```

### 3. Configure backend API URL (optional)

By default, the frontend targets `http://127.0.0.1:8010`.

If needed, override with an environment variable:

```bash
# .env.development
VITE_API_BASE_URL=http://127.0.0.1:8010
```

### 4. Start dev server

```bash
npm run dev
```

The Vite dev server is configured to run on:

- http://127.0.0.1:5184

### 5. Quality checks

```bash
npm run lint
npm run build
```
