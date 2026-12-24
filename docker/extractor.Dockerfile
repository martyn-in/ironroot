FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    binwalk \
    squashfs-tools \
    cpio \
    gzip \
    xz-utils \
    bzip2 \
    zstd \
    lzop \
    tar \
    mtd-utils \
    git \
    make \
    zlib1g-dev \
    liblzma-dev \
    python3 \
    python3-venv \
    python3-pip \
    liblzo2-dev \
    gcc \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# Build sasquatch for non-standard vendor SquashFS images (e.g. Broadcom shsq LZMA).
RUN git clone --depth 1 https://github.com/onekey-sec/sasquatch.git /tmp/sasquatch \
    && cd /tmp/sasquatch && ./build.sh \
    && rm -rf /tmp/sasquatch

# Install jefferson (JFFS2 extractor) into an isolated venv.
RUN python3 -m venv /opt/jefferson-venv \
    && /opt/jefferson-venv/bin/pip install --no-cache-dir jefferson \
    && ln -s /opt/jefferson-venv/bin/jefferson /usr/local/bin/jefferson

# Create unprivileged extraction user.
RUN useradd -m -u 10001 -s /usr/sbin/nologin extractor \
    && mkdir -p /input /output \
    && chown -R extractor:extractor /output

COPY docker/extract_firmware.sh /usr/local/bin/extract_firmware.sh
RUN chmod 0755 /usr/local/bin/extract_firmware.sh

USER extractor
WORKDIR /output

ENTRYPOINT ["/usr/local/bin/extract_firmware.sh"]
