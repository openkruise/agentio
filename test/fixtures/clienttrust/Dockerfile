# Copyright 2026 The Kruise Authors
# SPDX-License-Identifier: Apache-2.0
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
RUN apt-get update && apt-get install -y --no-install-recommends nodejs curl openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir requests==2.32.5 httpx==0.28.1
COPY test/fixtures/clienttrust/probe.py /opt/clienttrust/probe.py
CMD ["sleep", "infinity"]
