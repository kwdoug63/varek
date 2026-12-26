# SPDX-License-Identifier: MIT
#
# VAREK v1.58: the door in front of VAREK on Google Cloud Run, for Gemini
# Enterprise (docs/install/gemini-enterprise.md, section 5; the design's D4 (a)).
# It is nginx with one configuration, door.conf.template: a plain reverse proxy
# to VAREK's host over the VPC. Google Cloud Run checks who is calling before a
# request reaches it. It holds no secret and decides nothing.
#
# Before the build, put VAREK's host's certificate here as varek-host.pem (the
# certificate only, never its key: the whole directory is uploaded). At
# deploy, set VAREK_ADDR to the host's private address and port; without it
# nginx doesn't start, and the deploy fails.
#
# nginx, as an ordinary user (uid 101), pinned by digest. Dependabot updates it;
# CI builds this image and runs test_v1580's door checks on it
FROM nginxinc/nginx-unprivileged:1.31-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
# Google Cloud Run sets PORT itself
ENV PORT=8080
COPY varek-host.pem /etc/nginx/varek-host.pem
COPY door.conf.template /etc/nginx/templates/default.conf.template
