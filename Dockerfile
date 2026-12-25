FROM python:3.12-slim
RUN useradd --create-home --uid 10001 patchwatch
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY rules ./rules
RUN pip install --no-cache-dir ".[scan,postgres]"
USER patchwatch
ENV PATCHWATCH_HTTPS=1 \
    PATCHWATCH_DATABASE_URL=sqlite:////home/patchwatch/patchwatch.db
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["patchwatch", "serve", "--host", "0.0.0.0", "--port", "8000"]
