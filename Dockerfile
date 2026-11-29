FROM python:3.11-slim

WORKDIR /app

# Install Tesseract OCR & Poppler for scanned PDF/image text extraction and perceptual hashing
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    poppler-utils \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY backend /app/backend
COPY frontend /app/frontend
COPY tests /app/tests

ENV PYTHONPATH=/app/backend
ENV OFFERTRUST_HOST=0.0.0.0
ENV OFFERTRUST_PORT=8000

EXPOSE 8000

CMD ["sh", "-c", "python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
