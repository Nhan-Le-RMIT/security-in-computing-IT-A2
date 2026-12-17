FROM python:3.15-slim

# ping is needed by the admin tool (partner bank check)
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user that only owns the database folder
RUN useradd --create-home --uid 10001 appuser \
    && mkdir /data \
    && chown appuser /data

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY attacker ./attacker

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER appuser
EXPOSE 5000
# One worker: the secret key and database are created once. Debug mode is off.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "app:create_app()"]
