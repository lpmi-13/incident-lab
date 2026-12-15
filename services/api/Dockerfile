FROM python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
RUN pip install --no-cache-dir "psycopg[binary]==3.3.9"
WORKDIR /opt/incident-lab
COPY lab/__init__.py lab/service.py lab/auth.py lab/business.py lab/client.py ./lab/
RUN useradd --system --uid 10001 --home-dir /nonexistent lab
USER lab
EXPOSE 8000
CMD ["python", "-m", "lab.business"]
