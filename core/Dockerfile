ARG PYTHON_IMAGE=docker.m.daocloud.io/library/python:3.12-slim
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.9.18
# Wheel CDN mirror (uv.lock stores absolute files.pythonhosted.org URLs)
ARG PYPI_FILES_MIRROR=https://pypi.tuna.tsinghua.edu.cn
ARG UV_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

FROM ${UV_IMAGE} AS uvbin

FROM ${PYTHON_IMAGE}
ARG PYPI_FILES_MIRROR
ARG UV_INDEX_URL
COPY --from=uvbin /uv /usr/local/bin/uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    UV_INDEX_URL=${UV_INDEX_URL} \
    UV_NATIVE_TLS=1 \
    PATH="/app/.venv/bin:$PATH"

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# --frozen installs from lock URLs; rewrite CDN host so China builds don't hit pythonhosted.org
RUN sed -i "s|https://files.pythonhosted.org|${PYPI_FILES_MIRROR}|g" uv.lock \
 && sed -i "s|https://pypi.org/simple|${UV_INDEX_URL}|g" uv.lock \
 && uv sync --frozen --no-dev

EXPOSE 8080
CMD ["uvicorn", "oriole_core.main:app", "--host", "0.0.0.0", "--port", "8080"]
