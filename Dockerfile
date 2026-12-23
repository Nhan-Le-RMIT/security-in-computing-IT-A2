FROM python:3.15-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 appuser \
    && mkdir /data \
    && chown appuser /data

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY application ./application
COPY attacker ./attacker

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER appuser
EXPOSE 5000
CMD ["flask", "--app", "application:create_app", "run" , "--host=0.0.0.0", "--port=5000", "--debug"]
