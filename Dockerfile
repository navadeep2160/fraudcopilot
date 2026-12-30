FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 investigator
COPY . .
RUN mkdir -p workspace && chown investigator workspace
ENV PYTHONPATH=/app/src
USER investigator
CMD ["uvicorn", "fraudcopilot.live.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8765", "--no-access-log"]
