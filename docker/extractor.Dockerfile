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
    e2fsprogs \
    libarchive-tools \
    unar \
    p7zip-full \
    file \
    libmagic1 \
    git \
    make \
    ca-certificates \
    wget \
    patch \
    g++ \
    zlib1g-dev \
    liblzma-dev \
    liblz4-dev \
    libzstd-dev \
    python3 \
    python3-venv \
    python3-pip \
    liblzo2-dev \
    gcc \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# Build sasquatch for non-standard vendor SquashFS images (e.g. Broadcom shsq LZMA).
RUN git clone --depth 1 https://github.com/onekey-sec/sasquatch.git /tmp/sasquatch \
    && make -C /tmp/sasquatch/squashfs-tools -j"$(nproc)" \
    && make -C /tmp/sasquatch/squashfs-tools install INSTALL_DIR=/usr/local/bin \
    && rm -rf /tmp/sasquatch

# Install jefferson (JFFS2 extractor) into an isolated venv.
RUN python3 -m venv /opt/jefferson-venv \
    && /opt/jefferson-venv/bin/pip install --no-cache-dir jefferson \
    && ln -s /opt/jefferson-venv/bin/jefferson /usr/local/bin/jefferson

# Install isolated Python archive preprocessing dependencies (rarfile, py7zr, pycryptodomex, lz4, lzallright, zstandard).
RUN python3 -m venv /opt/ironroot-venv \
    && /opt/ironroot-venv/bin/pip install --no-cache-dir \
        "rarfile>=4.5" \
        "py7zr>=1.1.0" \
        "pycryptodomex>=3.20.0" \
        "lz4>=4.0.0" \
        "lzallright>=0.2.0" \
        "zstandard>=0.23.0"

# Copy minimal backend archive preprocessor modules into the container image.
RUN mkdir -p /opt/ironroot/backend
COPY backend/config.py /opt/ironroot/backend/config.py
COPY backend/extractor.py /opt/ironroot/backend/extractor.py
COPY backend/archive_extractor.py /opt/ironroot/backend/archive_extractor.py
COPY backend/archive_container_cli.py /opt/ironroot/backend/archive_container_cli.py
RUN touch /opt/ironroot/backend/__init__.py
ENV PYTHONPATH=/opt/ironroot

# Create unprivileged extraction user.
RUN useradd -m -u 10001 -s /usr/sbin/nologin extractor \
    && mkdir -p /input /output \
    && chown -R extractor:extractor /output

COPY docker/extract_firmware.sh /usr/local/bin/extract_firmware.sh
COPY docker/preprocess_archive.sh /usr/local/bin/preprocess_archive.sh
RUN chmod 0755 /usr/local/bin/extract_firmware.sh /usr/local/bin/preprocess_archive.sh

USER extractor
WORKDIR /output

ENTRYPOINT ["/usr/local/bin/extract_firmware.sh"]
