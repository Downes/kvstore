FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# /data holds per-user SQLite databases — mount a volume here
VOLUME ["/data"]

EXPOSE 5000

# One worker, because rate limits and the host re-check lock live in memory;
# several threads, so one slow outbound fetch (host agreements, issuer keys)
# can't stall every other request.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--timeout", "30", "wsgi:application"]
