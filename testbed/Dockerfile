# EAAI testbed image: Python standard library only, no third-party packages.
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
WORKDIR /app
COPY app/ /app/
ENV PYTHONUNBUFFERED=1
CMD ["sleep", "infinity"]
