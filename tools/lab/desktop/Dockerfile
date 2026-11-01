# SPDX-License-Identifier: AGPL-3.0-or-later
# Runtime for the official Linux desktop client (extracted AppImage) under Xvfb.
# The client itself is not in the image: it is mounted read-only from the lab cache,
# where it was verified against the BCS-1 manifest sha256. Lab use only.
FROM ubuntu@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    xvfb xauth dbus-x11 libgtk-3-0t64 libnss3 libasound2t64 libgbm1 libxss1 \
    libsecret-1-0 libnotify4 libxtst6 libatspi2.0-0t64 libdrm2 ca-certificates fonts-dejavu-core \
  && rm -rf /var/lib/apt/lists/*
# Chromium resolves the user's home through the passwd database, so the account must
# exist with the host uid that owns the mounted state directory (the lab passes it).
ARG LAB_UID=1000
RUN useradd --no-create-home --home-dir /home/lab/h --uid "$LAB_UID" --non-unique lab
USER lab
# Host networking shares the abstract X socket namespace with the host, where the lab's
# own xvfb-run usually holds :99. Start from :150 so the two servers never collide.
ENTRYPOINT ["xvfb-run", "-a", "-n", "150", "-s", "-screen 0 1280x900x24"]
