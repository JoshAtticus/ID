# Stage 1: Build Svelte 5 + Vite frontend
FROM node:22-slim AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm install
COPY frontend/ ./
RUN npm run build

# Stage 2: Python / Flask runtime
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Copy built frontend bundle from Stage 1
COPY --from=frontend-builder /app/static/dist ./static/dist

# Create necessary directories
RUN mkdir -p instance static/uploads

# Expose port
EXPOSE 3005

# Run with gunicorn
CMD ["gunicorn", "--bind", "0.0.0.0:3005", "--workers", "4", "--timeout", "120", "app:app"]
