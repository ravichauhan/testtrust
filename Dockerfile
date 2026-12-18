# syntax=docker/dockerfile:1

FROM python:3.11-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m pip install --upgrade build \
    && python -m build --wheel --outdir /wheels


FROM python:3.11-slim AS runtime

LABEL org.opencontainers.image.title="TestTrust" \
      org.opencontainers.image.description="Detect weakened tests, removed assertions, skips, and lowered coverage thresholds using Git + Python AST." \
      org.opencontainers.image.source="https://github.com/ravichauhan/testtrust" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 testtrust \
    && useradd --system --uid 10001 --gid testtrust --create-home testtrust

COPY --from=builder /wheels/*.whl /tmp/wheels/
RUN python -m pip install /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels

WORKDIR /repo
USER testtrust

ENTRYPOINT ["testtrust"]
CMD ["--help"]
