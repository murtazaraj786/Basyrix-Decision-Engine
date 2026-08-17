FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./

EXPOSE 8081

# Non-root: this service is reachable from the collector and should not run
# with more privilege than it needs.
RUN useradd --create-home --uid 10001 forwarder
USER forwarder

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8081"]
