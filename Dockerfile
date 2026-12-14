FROM node:24-slim AS dashboard
WORKDIR /src/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY rag ./rag
COPY --from=dashboard /src/frontend/dist ./frontend/dist
ENV SENTINEL_DB_PATH=/data/investigations.sqlite3
EXPOSE 8000
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
