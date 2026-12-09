FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

COPY --from=uv /uv /usr/local/bin/uv
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
       ca-certificates gcc libc6-dev libssl-dev make openssl python3 \
    && rm -rf /var/lib/apt/lists/*

RUN dpkg-query -W > /usr/local/share/pqlab-system-packages.tsv

WORKDIR /lab
ENV UV_PYTHON_DOWNLOADS=never MPLCONFIGDIR=/tmp/matplotlib
COPY pyproject.toml uv.lock ./
RUN uv sync --locked
COPY . .
RUN make setup
CMD ["make", "test"]
