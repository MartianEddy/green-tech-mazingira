FROM python:3.12-slim
RUN useradd --system --uid 10001 gt && mkdir /app /data && chown gt /data
WORKDIR /app
COPY server.py ./
COPY static ./static
USER gt
ENV GT_HOST=0.0.0.0 GT_PORT=8080 GT_DB=/data/gt.db
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s CMD python -c "import urllib.request as u;u.urlopen('http://127.0.0.1:8080/api/events',timeout=3)"
CMD ["python", "server.py"]
