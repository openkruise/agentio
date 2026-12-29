# Copyright 2026 The Kruise Authors
# SPDX-License-Identifier: Apache-2.0
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
RUN apt-get update && apt-get install -y --no-install-recommends nodejs curl openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir requests==2.32.5 httpx==0.28.1
COPY test/fixtures/clienttrust/probe.py /opt/clienttrust/probe.py
CMD ["sleep", "infinity"]
